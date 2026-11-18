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
    OPERATION_SEAL,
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
from journal_test_support import cursor_path, event
from synapse_fleet.cli import main
from synapse_fleet.operation_evidence import (
    APPROVED_FRESH,
    OBSERVED_EFFECTS,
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
    for _ in range(200):
        raw = await asyncio.wait_for(sock.recv(), timeout=5.0)
        msg = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
        if isinstance(msg, dict) and msg.get("type") == message_type:
            return msg
    raise TimeoutError(f"message type {message_type!r} did not arrive")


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
    for _ in range(200):
        raw = await asyncio.wait_for(sock.recv(), timeout=5.0)
        msg = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
        note = msg.get("note") if isinstance(msg, dict) else None
        if (
            isinstance(msg, dict)
            and msg.get("type") == "ledger_progress_posted"
            and isinstance(note, dict)
            and note.get("text") == text
        ):
            return
    raise TimeoutError(f"ledger note {(task_id, kind)!r} did not arrive")


async def _open_governed_attempt(
    worker: Any,
    reviewer: Any,
    approver: Any,
    *,
    task_id: str,
    op_id: str,
    key: str,
) -> tuple[str, str]:
    """Claim, declare with intent, review, approve and open one attempt on a real hub."""
    intent_doc = {
        "schema": INTENT_SCHEMA,
        "pre_state": "absent",
        "recovery_class": "reversible",
        "deadline": int(time.time()) + 600,
        "budget": "not_applicable",
        "egress": [],
        "tool": {"name": "render-report", "version": "1.0.0"},
        "arguments_sha256": hashlib.sha256(op_id.encode("ascii")).hexdigest(),
        "rule_generation": "prose-rules:2026-11-12T06:16:35Z",
        "required_assurance": "cooperative",
    }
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
        effect="file",
        effect_target={"path": "out/result.txt", "sha256": "c" * 64},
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
