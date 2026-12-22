# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the incident timeline over a hub's operation records
"""Answer the recovery question from operation records in an authenticated hub journal."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from pathlib import Path
from typing import Any

import pytest
from synapse_channel.core.acl import (
    CLAIM,
    MESSAGE,
    OPERATION_EVIDENCE,
    OPERATION_RESUME,
    OPERATION_SEAL,
    OPERATION_STOP,
    AclPolicy,
    AclRule,
)
from synapse_channel.core.approvals import APPROVAL_NOTE_KIND, format_approval_note
from synapse_channel.core.attempt_markers import LANDED, AttemptMarker
from synapse_channel.core.authorisation_intent import INTENT_SCHEMA
from synapse_channel.core.event_row_mac import load_or_create_row_mac_key, row_mac_key_path
from synapse_channel.core.execution_outcome import ExecutionOutcome, OutcomeState
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.operation_attempt_ledger import (
    OBSERVED_EFFECTS as CORE_OBSERVED_EFFECTS,
)
from synapse_channel.core.operation_attempt_ledger import (
    TERMINAL_OUTCOME_STATES as CORE_TERMINAL_OUTCOME_STATES,
)
from synapse_channel.core.operation_attempt_ledger import AttemptLedger
from synapse_channel.core.operation_attempts import APPROVED_FRESH as CORE_APPROVED_FRESH
from synapse_channel.core.persistence import EventStore
from synapse_channel.core.protocol import MessageType
from synapse_channel.core.result_verification_record import ResultVerification
from synapse_channel.core.verdict_records import (
    EVIDENCE_NOTE_KIND,
    VERDICT_NOTE_KIND,
    EvidenceRecord,
    VerdictRecord,
    format_evidence,
    format_verdict,
)

from claim_forward_test_support import claim, connect_client, read_until, running_hub, send
from hang_guard import HANG_GUARD_SECONDS
from journal_test_support import cursor_path, event
from synapse_fleet.cli import main
from synapse_fleet.operation_evidence import (
    APPROVED_FRESH,
    CLOSING_READBACKS,
    OBSERVED_EFFECTS,
    READBACK_APPLIED,
    READBACK_SEALED,
    READBACK_UNREAD,
    READBACK_UNSEALABLE,
    SCOPE_STOP_KINDS,
    TERMINAL_OUTCOME_STATES,
    OperationFacts,
    PeerView,
    attempt_states,
    collect,
    decide,
)
from synapse_fleet.peer_journal import PeerJournal

Row = tuple[str, dict[str, object]]


def _claim(task: str, epoch: int) -> Row:
    """Return one claim row at ``epoch``."""
    return "claim", {"task_id": task, "owner": "P/worker", "epoch": epoch, "ownership_epoch": epoch}


def _declared(task: str, op: str, epoch: int, **extra: object) -> Row:
    """Return one ``operation_declared`` row."""
    payload: dict[str, object] = {
        "task_id": task,
        "operation_id": op,
        "sender": "P/worker",
        "effect": "file",
        "path": "out.txt",
        "sha256": "e" * 64,
        "snapshot_epoch": epoch,
    }
    payload.update(extra)
    return "operation_declared", payload


def _verified(
    task: str, op: str, effect: str, result: str, observation: str, **extra: object
) -> Row:
    """Return one ``operation_verified`` row."""
    payload: dict[str, object] = {
        "task_id": task,
        "operation_id": op,
        "sender": "Q/checker",
        "verifier": "file_change",
        "communication": "confirmed_done",
        "effect": effect,
        "result": result,
        "observation": observation,
        "evidence": {},
    }
    payload.update(extra)
    return "operation_verified", payload


def _outcome(task: str, op: str, **extra: object) -> Row:
    """Return one ``operation_outcome`` row."""
    payload: dict[str, object] = {
        "task_id": task,
        "operation_id": op,
        "sender": "P/worker",
        "state": "confirmed_done",
        "boundary": "worker_process",
    }
    payload.update(extra)
    return "operation_outcome", payload


def _hub_journal(path: Path, rows: list[Row]) -> None:
    """Write rows the way a Core hub does: every row carries the row MAC."""
    store = EventStore(path)
    try:
        key = load_or_create_row_mac_key(
            row_mac_key_path(path), current_max_seq=0, log_has_macs=False
        )
        assert store.enable_row_mac(key) == ()
        for kind, payload in rows:
            store.append(kind, payload, ts=1_700_000_000.0)
    finally:
        store.close()


def _fresh_peer(root: Path) -> Path:
    """Create a peer journal whose cursor equals its tail."""
    state = root / "state"
    PeerJournal(state).append_events("hub-b", [event(1)])
    return state


def _verdict(
    tmp_path: Path,
    rows: list[Row],
    capsys: pytest.CaptureFixture[str],
    *,
    task: str = "T",
    state: Path | None = None,
) -> dict[str, object]:
    """Run ``incident timeline`` over ``rows`` and return the single task verdict."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    journal = tmp_path / "hub.db"
    _hub_journal(journal, rows)
    argv = ["incident", "timeline", str(journal), "--task", task, "--json"]
    if state is not None:
        argv += ["--state-dir", str(state), "--peer-id", "hub-b"]
    assert main(argv) == 0
    payload = json.loads(capsys.readouterr().out)
    verdict = payload["verdicts"][0]
    assert isinstance(verdict, dict)
    return verdict


def test_copied_core_attempt_constants_match_installed_core() -> None:
    """Keep Fleet's attempt-reconciliation constants identical to the installed Core."""
    assert TERMINAL_OUTCOME_STATES == CORE_TERMINAL_OUTCOME_STATES
    assert OBSERVED_EFFECTS == CORE_OBSERVED_EFFECTS
    assert APPROVED_FRESH == CORE_APPROVED_FRESH


def test_a_verified_effect_has_already_happened_even_after_a_partial_and_a_renewal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verified wins over a partial sibling, a later fence and a zero budget."""
    rows = [
        _claim("T", 3),
        _declared("T", "op-1", 3, budget_remaining=0),
        _declared("T", "op-1", 9, sender="OTHER/late"),
        _outcome("T", "op-1"),
        _verified("T", "op-1", "observed", "verified", "content_matches"),
        _declared("T", "op-2", 3),
        _verified("T", "op-2", "observed", "not_verified", "content_differs"),
        _claim("T", 9),
    ]
    verdict = _verdict(tmp_path, rows, capsys)
    assert verdict["verdict"] == "ALREADY_HAPPENED"
    assert verdict["evidence"] == "verified by file_change: content_matches"


@pytest.mark.parametrize(
    ("rows", "evidence"),
    [
        (
            [
                _claim("T", 3),
                _declared("T", "op-1", 3),
                _verified("T", "op-1", "observed", "not_verified", "content_differs"),
            ],
            "effect present but not the requested result",
        ),
        (
            [
                _claim("T", 3),
                _declared("T", "op-1", 3),
                _verified("T", "op-1", "unknown", "not_checked", "x"),
            ],
            "the effect could not be observed",
        ),
        (
            [_claim("T", 3), _declared("T", "op-1", 3), _outcome("T", "op-1")],
            "operation declared, effect not verified",
        ),
        (
            [
                _claim("T", 3),
                _declared("T", "op-1", 3),
                _verified("T", "op-1", "observed", "verified", "content_matches"),
                _verified("T", "op-1", "absent", "not_verified", "file_absent"),
            ],
            "verifications of op-1 disagree",
        ),
        (
            [_claim("T", 3), _verified("T", "op-9", "absent", "not_verified", "file_absent")],
            "op-9 has records but no declaration",
        ),
        (
            [
                _claim("T", 3),
                _declared("T", "op-1", 3),
                _verified("T", "op-1", "absent", "not_verified", "file_absent"),
                _claim("T", 4),
            ],
            "fence advanced past the declaration",
        ),
        (
            [
                _claim("T", 3),
                _declared("T", "op-1", 3, budget_remaining=0),
                _verified("T", "op-1", "absent", "not_verified", "file_absent"),
            ],
            "budget remaining is 0",
        ),
        (
            [("operation_declared", {"task_id": "T", "operation_id": ""})],
            "an operation record names no operation",
        ),
        (
            [("operation_declared", {"task_id": "T", "operation_id": "op", "snapshot_epoch": "3"})],
            "no usable snapshot epoch",
        ),
        (
            [
                (
                    "operation_declared",
                    {
                        "task_id": "T",
                        "operation_id": "op",
                        "snapshot_epoch": 3,
                        "budget_remaining": -1,
                    },
                )
            ],
            "an unusable budget",
        ),
        (
            [("operation_declared", {"task_id": "T", "operation_id": "op", "snapshot_epoch": 3})],
            "a declaration has no usable sender",
        ),
        ([_verified("T", "op", "absent", "verified", "x")], "an unknown effect or result"),
        ([_verified("T", "op", "unknown", "verified", "x")], "an unknown effect or result"),
        (
            [
                _declared("T", "op-1", 3),
                (
                    "operation_verified",
                    {
                        "task_id": "T",
                        "operation_id": "op-1",
                        "effect": "absent",
                        "result": "not_verified",
                    },
                ),
            ],
            "a verification has no usable sender",
        ),
        (
            [
                _declared("T", "op-1", 3),
                ("operation_attempt_answered", {"task_id": "T", "operation_id": "op-1"}),
            ],
            "an attempt answer has no usable answer",
        ),
        (
            [
                _declared("T", "op-1", 3),
                (
                    "operation_attempt_answered",
                    {
                        "task_id": "T",
                        "operation_id": "op-1",
                        "answer": "approved_fresh",
                        "sender": "P/worker",
                    },
                ),
            ],
            "an opened attempt lacks sender or attempt_id",
        ),
        (
            [
                _declared("T", "op-1", 3),
                ("operation_sealed", {"task_id": "T", "operation_id": "op-1"}),
            ],
            "a seal record names no attempt",
        ),
    ],
)
def test_anything_short_of_a_clean_answer_is_unknown(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    rows: list[Row],
    evidence: str,
) -> None:
    """Partial, unobservable, unverified, disagreeing, fenced and malformed tasks are unknown."""
    verdict = _verdict(tmp_path, rows, capsys, state=_fresh_peer(tmp_path))
    assert verdict["verdict"] == "UNKNOWN_INQUIRE"
    assert evidence in str(verdict["evidence"])


def _absent_task() -> list[Row]:
    """Return one declared operation independently verified absent."""
    return [
        _claim("T", 3),
        _declared("T", "op-1", 3),
        _verified("T", "op-1", "absent", "not_verified", "file_absent"),
    ]


def test_an_absent_effect_at_the_current_epoch_with_a_fresh_peer_may_be_retried(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Only the named, fresh peer makes a verified absence retryable."""
    verdict = _verdict(tmp_path, _absent_task(), capsys, state=_fresh_peer(tmp_path))
    assert verdict["verdict"] == "SAFE_TO_RETRY"
    assert verdict["evidence"] == (
        "effect verified absent; declared at the current epoch; cursor equals tail"
    )
    unchecked = _verdict(tmp_path / "unchecked", _absent_task(), capsys)
    assert (unchecked["verdict"], unchecked["evidence"]) == (
        "UNKNOWN_INQUIRE",
        "peer freshness not checked",
    )


def test_a_stale_or_unreadable_peer_blocks_the_retry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A cursor behind its tail is a stale node; a missing peer journal is unknown."""
    stale = tmp_path / "stale"
    PeerJournal(stale).append_events("hub-b", [event(1), event(2), event(3)])
    cursor_path(stale).write_text("1", encoding="ascii")
    verdict = _verdict(tmp_path / "a", _absent_task(), capsys, state=stale)
    assert (verdict["verdict"], verdict["evidence"]) == ("STALE_NODE", "cursor 1 is behind tail 3")
    missing = tmp_path / "missing"
    missing.mkdir()
    absent_peer = _verdict(tmp_path / "b", _absent_task(), capsys, state=missing)
    assert absent_peer["verdict"] == "UNKNOWN_INQUIRE"
    assert str(absent_peer["evidence"]).startswith("peer journal for hub-b")


def _decided(facts: OperationFacts, peer: PeerView) -> tuple[str, int | None, str]:
    """Return the non-empty decision for ``facts``."""
    result = decide(facts, peer)
    assert result is not None
    return result


def test_the_peer_view_decides_stale_ahead_and_fresh_in_that_order() -> None:
    """The retry rule reads the peer cursor only after every operation check passes."""
    facts = OperationFacts()
    for seq, (kind, payload) in enumerate(_absent_task(), start=1):
        collect(kind, seq, payload, facts)
    assert attempt_states(facts, "op-1") == ()
    assert attempt_states(facts, "absent-op") == ()
    assert _decided(facts, PeerView(cursors=((1, 3),)))[0] == "STALE_NODE"
    assert _decided(facts, PeerView(cursors=((4, 3),)))[2] == "cursor 4 is ahead of tail 3"
    assert _decided(facts, PeerView(problem="peer journal for hub-b cannot be read"))[2] == (
        "peer journal for hub-b cannot be read"
    )
    assert _decided(facts, PeerView(cursors=((3, 3),)))[0] == "SAFE_TO_RETRY"
    assert decide(OperationFacts(), PeerView()) is None
    ignored = OperationFacts()
    collect("chat", 1, {"task_id": "T"}, ignored)
    collect("claim", 2, {"task_id": "T", "epoch": True}, ignored)
    assert not ignored.present and ignored.claim_epochs == []


def test_attempt_outcome_and_seal_edge_branches_mirror_core() -> None:
    """Ignore non-fresh answers, non-terminal or foreign outcomes, and post-end seals."""
    facts = OperationFacts()
    rows: list[Row] = [
        _declared("T", "op-1", 1),
        (
            "operation_attempt_answered",
            {
                "task_id": "T",
                "operation_id": "op-1",
                "answer": "not_approved",
                "sender": "P/worker",
            },
        ),
        (
            "operation_attempt_answered",
            {
                "task_id": "T",
                "operation_id": "op-1",
                "answer": "approved_fresh",
                "sender": "P/worker",
                "attempt_id": "a1",
            },
        ),
        _outcome("T", "op-1", state="unknown"),
        _outcome("T", "op-1", sender="OTHER/worker"),
        ("operation_outcome", {"task_id": "T", "operation_id": "op-1", "state": "confirmed_done"}),
        _verified("T", "op-1", "unknown", "not_checked", "transient"),
        ("operation_sealed", {"task_id": "T", "operation_id": "op-1", "attempt_id": "other"}),
        _outcome("T", "op-1", state="confirmed_failed"),
        _outcome("T", "op-1", state="confirmed_done"),
        ("operation_sealed", {"task_id": "T", "operation_id": "op-1", "attempt_id": "a1"}),
    ]
    for seq, (kind, payload) in enumerate(rows, start=1):
        collect(kind, seq, payload, facts)
    states = attempt_states(facts, "op-1")
    assert len(states) == 1
    assert (states[0].ended, states[0].sealed, states[0].reconciled) == (True, False, False)


def test_a_peer_id_needs_a_state_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Naming a peer without a state directory is refused."""
    journal = tmp_path / "hub.db"
    _hub_journal(journal, _absent_task())
    assert main(["incident", "timeline", str(journal), "--peer-id", "hub-b"]) == 2
    assert "refused" in capsys.readouterr().err


def test_legacy_fields_on_other_rows_still_block_an_operation_answer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A malformed legacy field on the task is not hidden by its operation records."""
    rows = [*_absent_task(), ("task_update", {"task_id": "T", "cursor": "x", "tail": 1})]
    verdict = _verdict(tmp_path, rows, capsys, state=_fresh_peer(tmp_path))
    assert verdict["verdict"] == "UNKNOWN_INQUIRE"
    assert "cursor" in str(verdict["evidence"])


def _core_hub_verdict(
    journal: Path,
    task: str,
    capsys: pytest.CaptureFixture[str],
    *,
    state: Path,
) -> dict[str, object]:
    """Run ``incident timeline`` on a live Core hub's authenticated SQLite journal."""
    argv = [
        "incident",
        "timeline",
        str(journal),
        "--task",
        task,
        "--state-dir",
        str(state),
        "--peer-id",
        "hub-b",
        "--json",
    ]
    assert main(argv) == 0
    payload = json.loads(capsys.readouterr().out)
    verdict = payload["verdicts"][0]
    assert isinstance(verdict, dict)
    return verdict


async def test_a_declarers_self_verification_in_a_real_core_journal_counts_for_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A declarer's own verification row in a real Core journal never decides the task."""
    journal = tmp_path / "core_self_verify.db"
    store = EventStore(journal)
    key = load_or_create_row_mac_key(
        row_mac_key_path(journal), current_max_seq=0, log_has_macs=False
    )
    assert store.enable_row_mac(key) == ()
    policy = AclPolicy(
        [
            AclRule(CLAIM, "claim", "*", "", "anyone may claim"),
            AclRule(MESSAGE, "agent", "*", "", "anyone may message"),
            AclRule(OPERATION_EVIDENCE, "claim", "T*", "P", "executor reports outcomes"),
            AclRule(OPERATION_EVIDENCE, "claim", "T*", "Q", "checker observes"),
        ]
    )
    hub = SynapseHub(hub_id="syn-core", journal=store, acl_policy=policy, require_acl=True)
    try:
        async with running_hub(hub) as uri:
            worker = await connect_client(uri, "P/worker")
            checker = await connect_client(uri, "Q/checker")
            try:
                for task_id, op_id, effect, result in (
                    ("T1", "op-self-ok", "observed", "verified"),
                    ("T2", "op-self-abs", "absent", "not_verified"),
                    ("T3", "op-mixed", "absent", "not_verified"),
                ):
                    granted = await claim(
                        worker, "P/worker", task_id, "test", MessageType.CLAIM_GRANTED
                    )
                    await send(
                        worker,
                        sender="P/worker",
                        type=MessageType.OPERATION_RECORD,
                        record="declare",
                        task_id=task_id,
                        operation_id=op_id,
                        epoch=granted["epoch"],
                        effect="file",
                        effect_target={"path": "out.txt", "sha256": "c" * 64},
                    )
                    assert (await read_until(worker, MessageType.OPERATION_RECORD_RESULT))[
                        "status"
                    ] == "accepted"
                    body = ResultVerification(
                        op_id, "file_change", "confirmed_done", effect, result, "self check"
                    ).to_json()
                    await send(
                        worker,
                        sender="P/worker",
                        type=MessageType.OPERATION_RECORD,
                        record="verification",
                        task_id=task_id,
                        operation_id=op_id,
                        verification=body,
                    )
                    assert (await read_until(worker, MessageType.OPERATION_RECORD_RESULT))[
                        "status"
                    ] == "accepted"
                indep = ResultVerification(
                    "op-mixed", "file_change", "confirmed_done", "observed", "verified", "checked"
                ).to_json()
                await send(
                    checker,
                    sender="Q/checker",
                    type=MessageType.OPERATION_RECORD,
                    record="verification",
                    task_id="T3",
                    operation_id="op-mixed",
                    verification=indep,
                )
                assert (await read_until(checker, MessageType.OPERATION_RECORD_RESULT))[
                    "status"
                ] == "accepted"
            finally:
                await worker.close()
                await checker.close()
        replayed = AttemptLedger(store)
        assert replayed.summary("op-self-ok") == (False, ())
        assert replayed.summary("op-mixed") == (True, ())
    finally:
        store.close()
    peer = _fresh_peer(tmp_path)
    v_ok = _core_hub_verdict(journal, "T1", capsys, state=peer)
    assert (v_ok["verdict"], v_ok["evidence"]) == (
        "UNKNOWN_INQUIRE",
        "operation declared, effect not verified",
    )
    v_abs = _core_hub_verdict(journal, "T2", capsys, state=peer)
    assert (v_abs["verdict"], v_abs["evidence"]) == (
        "UNKNOWN_INQUIRE",
        "operation declared, effect not verified",
    )
    v_mixed = _core_hub_verdict(journal, "T3", capsys, state=peer)
    assert (v_mixed["verdict"], v_mixed["evidence"]) == (
        "ALREADY_HAPPENED",
        "verified by file_change: checked",
    )


async def _read_reply(sock: Any, message_type: str) -> dict[str, Any]:
    """Read frames on ``sock`` until one carries ``message_type``."""
    while True:
        raw = await asyncio.wait_for(sock.recv(), timeout=HANG_GUARD_SECONDS)
        msg = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
        if isinstance(msg, dict) and msg.get("type") == message_type:
            return msg


async def _post_note(sock: Any, sender: str, task_id: str, kind: str, text: str) -> None:
    """Post one progress note and wait until the hub broadcasts that exact note text."""
    await send(
        sock,
        sender=sender,
        type="ledger_progress",
        task_id=task_id,
        kind=kind,
        text=text,
    )
    while True:
        raw = await asyncio.wait_for(sock.recv(), timeout=HANG_GUARD_SECONDS)
        msg = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
        note = msg.get("note") if isinstance(msg, dict) else None
        if (
            isinstance(msg, dict)
            and msg.get("type") == "ledger_progress_posted"
            and isinstance(note, dict)
            and note.get("text") == text
        ):
            return


async def _open_governed_attempt(
    worker: Any,
    reviewer: Any,
    approver: Any,
    *,
    task_id: str,
    op_id: str,
    key: str,
    effect: str = "file",
) -> tuple[str, str]:
    """Claim, declare with intent, review, approve and open one attempt on a real hub."""
    intent_doc: dict[str, object] = {
        "schema": INTENT_SCHEMA,
        "pre_state": "b" * 40 if effect == "git_publication" else "absent",
        "recovery_class": "reversible",
        "deadline": int(time.time()) + 600,
        "budget": "not_applicable",
        "egress": [],
        "tool": {"name": "render-report", "version": "1.0.0"},
        "arguments_sha256": hashlib.sha256(op_id.encode("ascii")).hexdigest(),
        "rule_generation": "prose-rules:2026-11-12T06:16:35Z",
        "required_assurance": "cooperative",
    }
    if effect == "git_publication":
        intent_doc["changed_files"] = [{"path": "README.md", "mode": "100644"}]
    target = (
        {"repository": "repo", "branch": "main", "revision": "a" * 40}
        if effect == "git_publication"
        else {"path": "out/result.txt", "sha256": "c" * 64}
    )
    await send(worker, sender="P/worker", type="claim", task_id=task_id, description="test")
    granted = await _read_reply(worker, MessageType.CLAIM_GRANTED)
    epoch = int(granted["epoch"])
    await send(
        worker,
        sender="P/worker",
        type=MessageType.OPERATION_RECORD,
        record="declare",
        task_id=task_id,
        operation_id=op_id,
        epoch=epoch,
        effect=effect,
        effect_target=target,
        intent=intent_doc,
    )
    dec = await _read_reply(worker, MessageType.OPERATION_RECORD_RESULT)
    assert dec["status"] == "accepted"
    digest = str(dec["intent_sha256"])
    inp = hashlib.sha256(f"inp:{op_id}".encode("ascii")).hexdigest()
    for item in (inp, digest):
        await _post_note(
            reviewer,
            "P/reviewer",
            task_id,
            EVIDENCE_NOTE_KIND,
            format_evidence(EvidenceRecord(item, "P")),
        )
    await _post_note(
        reviewer,
        "P/reviewer",
        task_id,
        VERDICT_NOTE_KIND,
        format_verdict(VerdictRecord("P", digest, "accepted", (inp,), (), "P/reviewer", 1)),
    )
    await _post_note(
        approver,
        "P/approver",
        task_id,
        APPROVAL_NOTE_KIND,
        format_approval_note(subject=f"sha256:{digest}", state="approved", reason=op_id),
    )
    await send(
        worker,
        sender="P/worker",
        type=MessageType.OPERATION_ATTEMPT,
        task_id=task_id,
        operation_id=op_id,
        epoch=epoch,
        intent_sha256=digest,
        idem_key=key,
    )
    opened = await _read_reply(worker, MessageType.OPERATION_ATTEMPT_RESULT)
    assert opened["answer"] == "approved_fresh"
    return digest, str(opened["attempt_id"])


async def test_an_open_or_unreconciled_attempt_in_a_real_core_journal_blocks_safe_to_retry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Keep ALREADY_HAPPENED on open attempts and match Core's attempt states across every case."""
    journal = tmp_path / "core_attempts.db"
    store = EventStore(journal)
    key = load_or_create_row_mac_key(
        row_mac_key_path(journal), current_max_seq=0, log_has_macs=False
    )
    assert store.enable_row_mac(key) == ()
    policy = AclPolicy(
        [
            AclRule(CLAIM, "claim", "*", "", "anyone may claim"),
            AclRule(MESSAGE, "agent", "*", "", "anyone may message"),
            AclRule(OPERATION_EVIDENCE, "claim", "T*", "P", "executor reports outcomes"),
            AclRule(OPERATION_EVIDENCE, "claim", "T*", "Q", "checker observes"),
            AclRule(OPERATION_SEAL, "claim", "T*", "R", "recovery seals"),
        ]
    )
    hub = SynapseHub(
        hub_id="syn-core",
        journal=store,
        acl_policy=policy,
        verdict_gate_enabled=True,
    )
    try:
        async with running_hub(hub) as uri:
            worker = await connect_client(uri, "P/worker")
            reviewer = await connect_client(uri, "P/reviewer")
            approver = await connect_client(uri, "P/approver")
            checker = await connect_client(uri, "Q/checker")
            recovery = await connect_client(uri, "R/recovery")
            try:
                # T3: open attempt sealed + independent absent -> SAFE_TO_RETRY
                d3, a_sealed = await _open_governed_attempt(
                    worker, reviewer, approver, task_id="T3", op_id="op-sealed", key="k3"
                )
                marker = AttemptMarker("op-sealed", a_sealed, d3)
                await send(
                    recovery,
                    sender="R/recovery",
                    type=MessageType.OPERATION_RECORD,
                    record="seal",
                    task_id="T3",
                    operation_id="op-sealed",
                    seal={
                        "attempt_id": a_sealed,
                        "marker_ref": marker.ref,
                        "object_format": "sha1",
                        "marker_object": marker.objects("sha1").sealed,
                        "observation": LANDED,
                    },
                )
                assert (await _read_reply(recovery, MessageType.OPERATION_RECORD_RESULT))[
                    "status"
                ] == "accepted"
                await send(
                    checker,
                    sender="Q/checker",
                    type=MessageType.OPERATION_RECORD,
                    record="verification",
                    task_id="T3",
                    operation_id="op-sealed",
                    verification=ResultVerification(
                        "op-sealed",
                        "file_change",
                        "confirmed_done",
                        "absent",
                        "not_verified",
                        "gone",
                    ).to_json(),
                )
                assert (await _read_reply(checker, MessageType.OPERATION_RECORD_RESULT))[
                    "status"
                ] == "accepted"

                # T4: attempt ends first, then independent checker observes absent -> SAFE_TO_RETRY
                _d4, _a_rec = await _open_governed_attempt(
                    worker, reviewer, approver, task_id="T4", op_id="op-rec", key="k4"
                )
                await send(
                    worker,
                    sender="P/worker",
                    type=MessageType.OPERATION_RECORD,
                    record="outcome",
                    task_id="T4",
                    operation_id="op-rec",
                    report=ExecutionOutcome(
                        "op-rec", "worker_process", OutcomeState.CONFIRMED_FAILED, "failed"
                    ).to_json(),
                )
                assert (await _read_reply(worker, MessageType.OPERATION_RECORD_RESULT))[
                    "status"
                ] == "accepted"
                await send(
                    checker,
                    sender="Q/checker",
                    type=MessageType.OPERATION_RECORD,
                    record="verification",
                    task_id="T4",
                    operation_id="op-rec",
                    verification=ResultVerification(
                        "op-rec", "file_change", "confirmed_done", "absent", "not_verified", "gone"
                    ).to_json(),
                )
                assert (await _read_reply(checker, MessageType.OPERATION_RECORD_RESULT))[
                    "status"
                ] == "accepted"

                # T5: open attempt + independent verified -> ALREADY_HAPPENED
                _d5, _a_hap = await _open_governed_attempt(
                    worker, reviewer, approver, task_id="T5", op_id="op-hap", key="k5"
                )
                await send(
                    checker,
                    sender="Q/checker",
                    type=MessageType.OPERATION_RECORD,
                    record="verification",
                    task_id="T5",
                    operation_id="op-hap",
                    verification=ResultVerification(
                        "op-hap", "file_change", "confirmed_done", "observed", "verified", "present"
                    ).to_json(),
                )
                assert (await _read_reply(checker, MessageType.OPERATION_RECORD_RESULT))[
                    "status"
                ] == "accepted"

                # T1: open attempt + independent absent -> UNKNOWN_INQUIRE
                _d1, a_open = await _open_governed_attempt(
                    worker, reviewer, approver, task_id="T1", op_id="op-open", key="k1"
                )
                await send(
                    checker,
                    sender="Q/checker",
                    type=MessageType.OPERATION_RECORD,
                    record="verification",
                    task_id="T1",
                    operation_id="op-open",
                    verification=ResultVerification(
                        "op-open", "file_change", "confirmed_done", "absent", "not_checked", "pre"
                    ).to_json(),
                )
                assert (await _read_reply(checker, MessageType.OPERATION_RECORD_RESULT))[
                    "status"
                ] == "accepted"

                # T2: absent while open, then attempt ends with no later check -> UNKNOWN_INQUIRE
                _d2, a_unrec = await _open_governed_attempt(
                    worker, reviewer, approver, task_id="T2", op_id="op-unrec", key="k2"
                )
                await send(
                    checker,
                    sender="Q/checker",
                    type=MessageType.OPERATION_RECORD,
                    record="verification",
                    task_id="T2",
                    operation_id="op-unrec",
                    verification=ResultVerification(
                        "op-unrec", "file_change", "confirmed_done", "absent", "not_checked", "pre"
                    ).to_json(),
                )
                assert (await _read_reply(checker, MessageType.OPERATION_RECORD_RESULT))[
                    "status"
                ] == "accepted"
                await send(
                    worker,
                    sender="P/worker",
                    type=MessageType.OPERATION_RECORD,
                    record="outcome",
                    task_id="T2",
                    operation_id="op-unrec",
                    report=ExecutionOutcome(
                        "op-unrec", "worker_process", OutcomeState.NOT_STARTED, "aborted"
                    ).to_json(),
                )
                assert (await _read_reply(worker, MessageType.OPERATION_RECORD_RESULT))[
                    "status"
                ] == "accepted"
            finally:
                for sock in (worker, reviewer, approver, checker, recovery):
                    await sock.close()

        # Differential comparison between Core's AttemptLedger and Fleet's evaluator
        core_ledger = AttemptLedger(store)
        by_task: dict[str, OperationFacts] = {}
        for stored in store.iter_events():
            tid = stored.payload.get("task_id")
            if isinstance(tid, str) and tid:
                collect(
                    stored.kind,
                    stored.seq,
                    stored.payload,
                    by_task.setdefault(tid, OperationFacts()),
                )
        for tid, oid in (
            ("T1", "op-open"),
            ("T2", "op-unrec"),
            ("T3", "op-sealed"),
            ("T4", "op-rec"),
            ("T5", "op-hap"),
        ):
            core_attempts = core_ledger.operations[oid].attempts
            fleet_attempts = attempt_states(by_task[tid], oid)
            assert [
                (a.attempt_id, a.executor, a.ended, a.sealed, a.reconciled) for a in fleet_attempts
            ] == [
                (a.attempt_id, a.executor, a.ended, a.sealed, a.reconciled) for a in core_attempts
            ]
    finally:
        store.close()

    peer = _fresh_peer(tmp_path)
    v1 = _core_hub_verdict(journal, "T1", capsys, state=peer)
    assert v1["verdict"] == "UNKNOWN_INQUIRE" and a_open in str(v1["evidence"])
    v2 = _core_hub_verdict(journal, "T2", capsys, state=peer)
    assert v2["verdict"] == "UNKNOWN_INQUIRE" and a_unrec in str(v2["evidence"])
    v3 = _core_hub_verdict(journal, "T3", capsys, state=peer)
    assert v3["verdict"] == "SAFE_TO_RETRY"
    v4 = _core_hub_verdict(journal, "T4", capsys, state=peer)
    assert v4["verdict"] == "SAFE_TO_RETRY"
    v5 = _core_hub_verdict(journal, "T5", capsys, state=peer)
    assert v5["verdict"] == "ALREADY_HAPPENED"


async def test_scope_stops_resumes_and_stop_readbacks_in_a_real_core_journal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Seal ended attempts via stop_readback, hold retry under standing stops and lift on resume."""
    journal = tmp_path / "core_stops.db"
    store = EventStore(journal)
    key = load_or_create_row_mac_key(
        row_mac_key_path(journal), current_max_seq=0, log_has_macs=False
    )
    assert store.enable_row_mac(key) == ()
    policy = AclPolicy(
        [
            AclRule(CLAIM, "claim", "*", "", "anyone may claim"),
            AclRule(MESSAGE, "agent", "*", "", "anyone may message"),
            AclRule(OPERATION_EVIDENCE, "claim", "S*", "P", "executor reports outcomes"),
            AclRule(OPERATION_EVIDENCE, "claim", "S*", "Q", "checker observes"),
            AclRule(OPERATION_SEAL, "claim", "S*", "R", "recovery records stop readbacks"),
            AclRule(OPERATION_STOP, "stop-scope", "*", "R", "recovery stops scopes"),
            AclRule(OPERATION_RESUME, "stop-scope", "*", "S", "operator resumes scopes"),
        ]
    )
    hub = SynapseHub(
        hub_id="syn-stops",
        journal=store,
        acl_policy=policy,
        verdict_gate_enabled=True,
    )
    try:
        async with running_hub(hub) as uri:
            worker = await connect_client(uri, "P/worker")
            reviewer = await connect_client(uri, "P/reviewer")
            approver = await connect_client(uri, "P/approver")
            checker = await connect_client(uri, "Q/checker")
            recovery = await connect_client(uri, "R/recovery")
            operator = await connect_client(uri, "S/operator")
            try:
                # S1: absent while open, then ended, then stopped -> stop_readback seals it!
                d1, a1 = await _open_governed_attempt(
                    worker,
                    reviewer,
                    approver,
                    task_id="S1",
                    op_id="op-rb-seal",
                    key="ks1",
                    effect="git_publication",
                )
                await send(
                    checker,
                    sender="Q/checker",
                    type=MessageType.OPERATION_RECORD,
                    record="verification",
                    task_id="S1",
                    operation_id="op-rb-seal",
                    verification=ResultVerification(
                        "op-rb-seal",
                        "git_publication",
                        "confirmed_done",
                        "absent",
                        "not_checked",
                        "pre",
                    ).to_json(),
                )
                assert (await _read_reply(checker, MessageType.OPERATION_RECORD_RESULT))[
                    "status"
                ] == "accepted"
                await send(
                    worker,
                    sender="P/worker",
                    type=MessageType.OPERATION_RECORD,
                    record="outcome",
                    task_id="S1",
                    operation_id="op-rb-seal",
                    report=ExecutionOutcome(
                        "op-rb-seal", "worker_process", OutcomeState.CONFIRMED_FAILED, "crashed"
                    ).to_json(),
                )
                assert (await _read_reply(worker, MessageType.OPERATION_RECORD_RESULT))[
                    "status"
                ] == "accepted"

                # S2: attempt ends, stopped, stop_readback reads applied marker + absent check
                d2, a2 = await _open_governed_attempt(
                    worker,
                    reviewer,
                    approver,
                    task_id="S2",
                    op_id="op-rb-applied",
                    key="ks2",
                    effect="git_publication",
                )
                await send(
                    worker,
                    sender="P/worker",
                    type=MessageType.OPERATION_RECORD,
                    record="outcome",
                    task_id="S2",
                    operation_id="op-rb-applied",
                    report=ExecutionOutcome(
                        "op-rb-applied", "worker_process", OutcomeState.CONFIRMED_FAILED, "timeout"
                    ).to_json(),
                )
                assert (await _read_reply(worker, MessageType.OPERATION_RECORD_RESULT))[
                    "status"
                ] == "accepted"

                # Stop project:P, listing both S1 and S2's ended-but-unreconciled attempts
                await send(
                    recovery,
                    sender="R/recovery",
                    type=MessageType.OPERATION_STOP,
                    scope="project:P",
                    reason="halt project P",
                    idem_key="stop-p-1",
                )
                stopped = await _read_reply(recovery, MessageType.OPERATION_STOP_RESULT)
                assert stopped["answer"] == "stop_recorded"
                stop_seq = int(stopped["seq"])

                # Record sealed stop_readback for S1 (no operation_sealed row!)
                m1 = AttemptMarker("op-rb-seal", a1, d1)
                await send(
                    recovery,
                    sender="R/recovery",
                    type=MessageType.OPERATION_RECORD,
                    record="stop_readback",
                    task_id="S1",
                    operation_id="op-rb-seal",
                    readback={
                        "stop_seq": stop_seq,
                        "attempt_id": a1,
                        "result": READBACK_SEALED,
                        "marker_ref": m1.ref,
                        "object_format": "sha1",
                        "marker_object": m1.objects("sha1").sealed,
                    },
                )
                assert (await _read_reply(recovery, MessageType.OPERATION_RECORD_RESULT))[
                    "status"
                ] == "accepted"

                # Record applied stop_readback for S2, then an absent check -> disagreement!
                m2 = AttemptMarker("op-rb-applied", a2, d2)
                await send(
                    recovery,
                    sender="R/recovery",
                    type=MessageType.OPERATION_RECORD,
                    record="stop_readback",
                    task_id="S2",
                    operation_id="op-rb-applied",
                    readback={
                        "stop_seq": stop_seq,
                        "attempt_id": a2,
                        "result": READBACK_APPLIED,
                        "marker_ref": m2.ref,
                        "object_format": "sha1",
                        "marker_object": m2.objects("sha1").applied,
                    },
                )
                assert (await _read_reply(recovery, MessageType.OPERATION_RECORD_RESULT))[
                    "status"
                ] == "accepted"
                await send(
                    checker,
                    sender="Q/checker",
                    type=MessageType.OPERATION_RECORD,
                    record="verification",
                    task_id="S2",
                    operation_id="op-rb-applied",
                    verification=ResultVerification(
                        "op-rb-applied",
                        "git_publication",
                        "confirmed_done",
                        "absent",
                        "not_verified",
                        "branch moved",
                    ).to_json(),
                )
                assert (await _read_reply(checker, MessageType.OPERATION_RECORD_RESULT))[
                    "status"
                ] == "accepted"

                peer = _fresh_peer(tmp_path / "peer-before-resume")
                # While project:P is stopped, S1's attempt is sealed via stop_readback,
                # yet retry stays blocked by the standing stop!
                s1_stopped = _core_hub_verdict(journal, "S1", capsys, state=peer)
                assert s1_stopped == {
                    "task_id": "S1",
                    "verdict": "UNKNOWN_INQUIRE",
                    "evidence_seq": stop_seq,
                    "evidence": "scope project:P is stopped",
                }
                s2_disagree = _core_hub_verdict(journal, "S2", capsys, state=peer)
                assert s2_disagree["verdict"] == "UNKNOWN_INQUIRE"
                assert "disagree" in str(s2_disagree["evidence"])

                # Now S/operator resumes project:P -> S1 becomes SAFE_TO_RETRY, S2 stays UNKNOWN
                await send(
                    operator,
                    sender="S/operator",
                    type=MessageType.OPERATION_RESUME,
                    scope="project:P",
                    reason="cleared after marker readback",
                    case="another_person",
                    idem_key="resume-p-1",
                )
                resumed = await _read_reply(operator, MessageType.OPERATION_STOP_RESULT)
                assert resumed["answer"] == "resumed"
            finally:
                for sock in (worker, reviewer, approver, checker, recovery, operator):
                    await sock.close()

        core_ledger = AttemptLedger(store)
        by_task: dict[str, OperationFacts] = {"S1": OperationFacts(), "S2": OperationFacts()}
        for stored in store.iter_events():
            if stored.kind in SCOPE_STOP_KINDS:
                for tf in by_task.values():
                    collect(stored.kind, stored.seq, stored.payload, tf)
                continue
            tid = stored.payload.get("task_id")
            if isinstance(tid, str) and tid in by_task:
                collect(stored.kind, stored.seq, stored.payload, by_task[tid])
        for tid, oid in (("S1", "op-rb-seal"), ("S2", "op-rb-applied")):
            core_attempts = core_ledger.operations[oid].attempts
            fleet_attempts = attempt_states(by_task[tid], oid)
            assert [
                (a.attempt_id, a.executor, a.ended, a.sealed, a.reconciled) for a in fleet_attempts
            ] == [
                (a.attempt_id, a.executor, a.ended, a.sealed, a.reconciled) for a in core_attempts
            ]
    finally:
        store.close()

    peer_after = _fresh_peer(tmp_path / "peer-after-resume")
    s1_resumed = _core_hub_verdict(journal, "S1", capsys, state=peer_after)
    assert s1_resumed["verdict"] == "SAFE_TO_RETRY"
    s2_after = _core_hub_verdict(journal, "S2", capsys, state=peer_after)
    assert s2_after["verdict"] == "UNKNOWN_INQUIRE"
    assert "disagree" in str(s2_after["evidence"])


def test_stop_scopes_readback_transitions_and_malformed_stop_rows() -> None:
    """Cover scope hierarchy, unread-to-closing transitions, sha256 markers and malformed rows."""
    from synapse_channel.core.operation_stop_readbacks import CLOSING_RESULTS as CORE_CLOSING

    assert CLOSING_READBACKS == CORE_CLOSING
    attempt_id = "ab" * 16
    other_attempt = "cd" * 16
    digest = "ef" * 32
    marker_256 = AttemptMarker("op-git", attempt_id, digest)
    peer = PeerView(cursors=((10, 10),))

    # unread superseded by sha256 sealed read-back; a second attempt in the same operation
    # stays untouched by the first's read-back; closed read-back is not overwritten by unread.
    base_rows: list[Row] = [
        _claim("T", 1),
        _declared("T", "op-git", 1, effect="git_publication", intent_sha256=digest),
        (
            "operation_attempt_answered",
            {
                "task_id": "T",
                "operation_id": "op-git",
                "sender": "P/worker",
                "answer": "approved_fresh",
                "attempt_id": attempt_id,
            },
        ),
        (
            "operation_attempt_answered",
            {
                "task_id": "T",
                "operation_id": "op-git",
                "sender": "P/other",
                "answer": "approved_fresh",
                "attempt_id": other_attempt,
            },
        ),
        _verified("T", "op-git", "absent", "not_checked", "pre"),
        _outcome("T", "op-git", state="confirmed_failed"),
        _outcome("T", "op-git", sender="P/other", state="not_started"),
        (
            "operation_stopped",
            {
                "scope": "effect:git_publication",
                "listed": [
                    {"operation_id": "op-git", "attempt_id": attempt_id},
                    {"operation_id": "op-git", "attempt_id": other_attempt},
                ],
            },
        ),
        (
            "operation_stop_readback",
            {
                "task_id": "T",
                "operation_id": "op-git",
                "stop_seq": 8,
                "attempt_id": attempt_id,
                "result": READBACK_UNREAD,
                "reason": "not_reached",
            },
        ),
        (
            "operation_stop_readback",
            {
                "task_id": "T",
                "operation_id": "op-git",
                "stop_seq": 8,
                "attempt_id": attempt_id,
                "result": READBACK_SEALED,
                "marker_ref": marker_256.ref,
                "object_format": "sha256",
                "marker_object": marker_256.objects("sha256").sealed,
            },
        ),
        (
            "operation_stop_readback",
            {
                "task_id": "T",
                "operation_id": "op-git",
                "stop_seq": 8,
                "attempt_id": other_attempt,
                "result": READBACK_UNSEALABLE,
            },
        ),
    ]
    facts = OperationFacts()
    for seq, (kind, payload) in enumerate(base_rows, start=1):
        collect(kind, seq, payload, facts)
    # other_attempt had unsealable (not sealed or reconciled), so attempt guard fires first
    assert decide(facts, peer) == (
        "UNKNOWN_INQUIRE",
        4,
        f"attempt {other_attempt} of op-git is neither sealed nor reconciled",
    )
    # Reconcile other_attempt via post-end absent check; effect:git_publication stop now blocks
    collect(
        "operation_verified", 12, _verified("T", "op-git", "absent", "not_verified", "ok")[1], facts
    )
    assert decide(facts, peer) == ("UNKNOWN_INQUIRE", 8, "scope effect:git_publication is stopped")

    # Resume effect:git_publication, stop installation, then resume installation -> SAFE_TO_RETRY
    collect("operation_resumed", 13, {"scope": "effect:git_publication"}, facts)
    collect("operation_stopped", 14, {"scope": "installation"}, facts)
    assert decide(facts, peer) == ("UNKNOWN_INQUIRE", 14, "scope installation is stopped")
    collect("operation_resumed", 15, {"scope": "installation"}, facts)
    verdict = decide(facts, peer)
    assert verdict is not None and verdict[0] == "SAFE_TO_RETRY"

    # Declaration without optional effect field still checks operation/project/installation scopes
    no_effect = OperationFacts()
    collect(
        "operation_declared",
        1,
        {"task_id": "T", "operation_id": "op", "sender": "P/w", "snapshot_epoch": 1},
        no_effect,
    )
    collect(
        "operation_verified",
        2,
        _verified("T", "op", "absent", "not_verified", "gone")[1],
        no_effect,
    )
    collect("operation_stopped", 3, {"scope": "operation:op"}, no_effect)
    assert decide(no_effect, peer) == ("UNKNOWN_INQUIRE", 3, "scope operation:op is stopped")

    # Applied read-back kept first is not overwritten by a later unread read-back
    applied_facts = OperationFacts()
    collect(
        "operation_declared",
        1,
        _declared("T", "op-git", 1, effect="git_publication", intent_sha256=digest)[1],
        applied_facts,
    )
    collect(
        "operation_attempt_answered",
        2,
        {
            "task_id": "T",
            "operation_id": "op-git",
            "sender": "P/worker",
            "answer": "approved_fresh",
            "attempt_id": attempt_id,
        },
        applied_facts,
    )
    collect(
        "operation_stopped",
        3,
        {
            "scope": "operation:op-git",
            "listed": [{"operation_id": "op-git", "attempt_id": attempt_id}],
        },
        applied_facts,
    )
    collect(
        "operation_stop_readback",
        4,
        {
            "task_id": "T",
            "operation_id": "op-git",
            "stop_seq": 3,
            "attempt_id": attempt_id,
            "result": READBACK_APPLIED,
            "marker_ref": marker_256.ref,
            "object_format": "sha256",
            "marker_object": marker_256.objects("sha256").applied,
        },
        applied_facts,
    )
    collect(
        "operation_stop_readback",
        5,
        {
            "task_id": "T",
            "operation_id": "op-git",
            "stop_seq": 3,
            "attempt_id": attempt_id,
            "result": READBACK_UNREAD,
        },
        applied_facts,
    )
    assert applied_facts.stop_readbacks[(3, attempt_id)] == READBACK_APPLIED
    # An unsealable read-back kept first is not overwritten by a later applied read-back
    unsealable_first = OperationFacts()
    collect(
        "operation_declared",
        1,
        _declared("T", "op-git", 1, effect="git_publication", intent_sha256=digest)[1],
        unsealable_first,
    )
    collect(
        "operation_stopped",
        2,
        {
            "scope": "operation:op-git",
            "listed": [{"operation_id": "op-git", "attempt_id": attempt_id}],
        },
        unsealable_first,
    )
    collect(
        "operation_stop_readback",
        3,
        {
            "task_id": "T",
            "operation_id": "op-git",
            "stop_seq": 2,
            "attempt_id": attempt_id,
            "result": READBACK_UNSEALABLE,
        },
        unsealable_first,
    )
    collect(
        "operation_stop_readback",
        4,
        {
            "task_id": "T",
            "operation_id": "op-git",
            "stop_seq": 2,
            "attempt_id": attempt_id,
            "result": READBACK_APPLIED,
            "marker_ref": marker_256.ref,
            "object_format": "sha256",
            "marker_object": marker_256.objects("sha256").applied,
        },
        unsealable_first,
    )
    assert unsealable_first.stop_readbacks[(2, attempt_id)] == READBACK_UNSEALABLE
    assert unsealable_first.operations["op-git"].applied_readbacks == []

    # Every malformed stop / stop_readback shape fails closed to UNKNOWN_INQUIRE
    malformed_cases: list[tuple[list[Row], str]] = [
        (
            [_declared("T", "op", 1), ("operation_stopped", {"scope": ""})],
            "names no scope",
        ),
        (
            [
                _declared("T", "op", 1),
                ("operation_stopped", {"scope": "installation", "listed": "bad"}),
            ],
            "unusable listed field",
        ),
        (
            [
                _declared("T", "op", 1),
                ("operation_stopped", {"scope": "installation", "listed": ["bad"]}),
            ],
            "malformed listed entry",
        ),
        (
            [
                _declared("T", "op", 1),
                (
                    "operation_stopped",
                    {"scope": "installation", "listed": [{"operation_id": "op"}]},
                ),
            ],
            "incomplete listed entry",
        ),
        (
            [
                _declared("T", "op", 1),
                (
                    "operation_stop_readback",
                    {"task_id": "T", "operation_id": "op", "stop_seq": True},
                ),
            ],
            "unusable stop, attempt or result",
        ),
        (
            [
                _declared("T", "op", 1),
                (
                    "operation_stop_readback",
                    {
                        "task_id": "T",
                        "operation_id": "op",
                        "stop_seq": 1,
                        "attempt_id": attempt_id,
                        "result": READBACK_UNREAD,
                    },
                ),
            ],
            "did not list",
        ),
        (
            [
                _declared("T", "op-git", 1, intent_sha256=digest),
                (
                    "operation_stopped",
                    {
                        "scope": "installation",
                        "listed": [{"operation_id": "op-git", "attempt_id": attempt_id}],
                    },
                ),
                (
                    "operation_stop_readback",
                    {
                        "task_id": "T",
                        "operation_id": "op-git",
                        "stop_seq": 2,
                        "attempt_id": attempt_id,
                        "result": READBACK_SEALED,
                    },
                ),
            ],
            "lacks marker fields",
        ),
        (
            [
                _declared("T", "op-git", 1, intent_sha256=digest),
                (
                    "operation_stopped",
                    {
                        "scope": "installation",
                        "listed": [{"operation_id": "op-git", "attempt_id": attempt_id}],
                    },
                ),
                (
                    "operation_stop_readback",
                    {
                        "task_id": "T",
                        "operation_id": "op-git",
                        "stop_seq": 2,
                        "attempt_id": attempt_id,
                        "result": READBACK_SEALED,
                        "marker_ref": marker_256.ref,
                        "object_format": "sha256",
                        "marker_object": "0" * 64,
                    },
                ),
            ],
            "does not match",
        ),
        (
            [
                _declared("T", "op-git", 1),
                (
                    "operation_stopped",
                    {
                        "scope": "installation",
                        "listed": [{"operation_id": "op-git", "attempt_id": attempt_id}],
                    },
                ),
                (
                    "operation_stop_readback",
                    {
                        "task_id": "T",
                        "operation_id": "op-git",
                        "stop_seq": 2,
                        "attempt_id": attempt_id,
                        "result": READBACK_SEALED,
                        "marker_ref": marker_256.ref,
                        "object_format": "md5",
                        "marker_object": "0" * 40,
                    },
                ),
            ],
            "does not match",
        ),
    ]
    for rows, expected in malformed_cases:
        f = OperationFacts()
        for seq, (kind, payload) in enumerate(rows, start=1):
            collect(kind, seq, payload, f)
        res = decide(f, peer)
        assert res is not None and res[0] == "UNKNOWN_INQUIRE" and expected in res[2]


def test_an_applied_readback_after_unread_still_disagrees_with_absent() -> None:
    """Upgrading unread to applied keeps the disagreement with an independent absent check."""
    attempt_id = "ab" * 16
    digest = "ef" * 32
    marker = AttemptMarker("op-git", attempt_id, digest)
    peer = PeerView(cursors=((20, 20),))
    rows: list[Row] = [
        _declared("T", "op-git", 1, effect="git_publication", intent_sha256=digest),
        (
            "operation_attempt_answered",
            {
                "task_id": "T",
                "operation_id": "op-git",
                "sender": "P/worker",
                "answer": APPROVED_FRESH,
                "attempt_id": attempt_id,
            },
        ),
        _outcome("T", "op-git", state="confirmed_failed"),
        (
            "operation_stopped",
            {
                "scope": "operation:op-git",
                "listed": [{"operation_id": "op-git", "attempt_id": attempt_id}],
            },
        ),
        (
            "operation_stop_readback",
            {
                "task_id": "T",
                "operation_id": "op-git",
                "stop_seq": 4,
                "attempt_id": attempt_id,
                "result": READBACK_UNREAD,
            },
        ),
        (
            "operation_stop_readback",
            {
                "task_id": "T",
                "operation_id": "op-git",
                "stop_seq": 4,
                "attempt_id": attempt_id,
                "result": READBACK_APPLIED,
                "marker_ref": marker.ref,
                "object_format": "sha256",
                "marker_object": marker.objects("sha256").applied,
            },
        ),
        ("operation_resumed", {"scope": "operation:op-git"}),
        _verified("T", "op-git", "absent", "not_verified", "gone"),
    ]
    facts = OperationFacts()
    for seq, (kind, payload) in enumerate(rows, start=1):
        collect(kind, seq, payload, facts)
    verdict = decide(facts, peer)
    assert verdict is not None and verdict[0] == "UNKNOWN_INQUIRE" and "disagree" in verdict[2]
