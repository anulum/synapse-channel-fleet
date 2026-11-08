# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the incident timeline over a hub's operation records
"""Answer the recovery question from operation records in an authenticated hub journal."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from synapse_channel.core.event_row_mac import load_or_create_row_mac_key, row_mac_key_path
from synapse_channel.core.persistence import EventStore

from journal_test_support import cursor_path, event
from synapse_fleet.cli import main
from synapse_fleet.operation_evidence import OperationFacts, PeerView, collect, decide
from synapse_fleet.peer_journal import PeerJournal

Row = tuple[str, dict[str, object]]


def _claim(task: str, epoch: int) -> Row:
    return "claim", {"task_id": task, "owner": "P/worker", "epoch": epoch, "ownership_epoch": epoch}


def _declared(task: str, op: str, epoch: int, **extra: object) -> Row:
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


def _verified(task: str, op: str, effect: str, result: str, observation: str) -> Row:
    return "operation_verified", {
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


def _outcome(task: str, op: str) -> Row:
    return "operation_outcome", {
        "task_id": task,
        "operation_id": op,
        "state": "confirmed_done",
        "boundary": "worker_process",
    }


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


def test_a_verified_effect_has_already_happened_even_after_a_partial_and_a_renewal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verified wins over a partial sibling, a later fence and a zero budget."""
    rows = [
        _claim("T", 3),
        _declared("T", "op-1", 3, budget_remaining=0),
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
        ([_verified("T", "op", "absent", "verified", "x")], "an unknown effect or result"),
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
    result = decide(facts, peer)
    assert result is not None
    return result


def test_the_peer_view_decides_stale_ahead_and_fresh_in_that_order() -> None:
    """The retry rule reads the peer cursor only after every operation check passes."""
    facts = OperationFacts()
    for seq, (kind, payload) in enumerate(_absent_task(), start=1):
        collect(kind, seq, payload, facts)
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
