# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — participant, message and task checks read from the peer mirror
"""Mirror evidence inside the window decides each check; older evidence is history only."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_merge import HubEvent
from synapse_channel.core.persistence import StoredEvent

from synapse_fleet import cli, ops_mirror
from synapse_fleet.fleet_config import load_fleet_config
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.ops_mirror import mirror_checks, with_mirror_checks
from synapse_fleet.ops_view import FAILED, NOT_APPLICABLE, OK, UNKNOWN, OpsReport
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus, write_status

NOW = 10_000.0


def _row(seq: int, kind: str, ts: float, peer: str = "hub-a", **payload: Any) -> HubEvent:
    return HubEvent(hub_id=peer, seq=seq, ts=ts, kind=kind, payload=payload)


def _declared(seq: int, ts: float, task: str, operation: str) -> HubEvent:
    return _row(
        seq,
        EventKind.OPERATION_DECLARED,
        ts,
        task_id=task,
        operation_id=operation,
        sender="PROJ/worker",
        snapshot_epoch=1,
    )


def _verified(
    seq: int,
    ts: float,
    task: str,
    operation: str,
    effect: str,
    result: str,
    *,
    sender: str = "OTHER/checker",
) -> HubEvent:
    return _row(
        seq,
        EventKind.OPERATION_VERIFIED,
        ts,
        task_id=task,
        operation_id=operation,
        sender=sender,
        effect=effect,
        result=result,
    )


def _check(events: list[HubEvent], name: str, *, window: float = 3600.0) -> Any:
    checks = mirror_checks(["hub-a"], events, now=NOW, window=window)
    return next(check for check in checks if check.name == name)


def test_participant_reachability_follows_recent_activity_or_failed_delivery() -> None:
    active = _check([_row(1, EventKind.MAILBOX_WATERMARK, NOW - 10)], "participant_reachable")
    assert (active.state, active.evidence_at) == (OK, NOW - 10)
    unreached = _check(
        [_row(1, EventKind.DELIVERY_RECEIPT_IMMEDIATE, NOW - 5, message_seq=7, delivered=False)],
        "participant_reachable",
    )
    assert unreached.state == FAILED
    # A participant seen before, with no current evidence either way, is not known reachable.
    idle = _check([_row(1, EventKind.CLAIM, NOW - 7200)], "participant_reachable")
    assert (idle.state, idle.evidence_at) == (UNKNOWN, NOW - 7200)
    # A peer on which no participant was ever seen has nobody to reach.
    nobody = _check([_row(1, EventKind.CHAT, NOW - 10)], "participant_reachable")
    assert (nobody.state, nobody.evidence_at) == (NOT_APPLICABLE, None)


def test_messages_are_judged_by_their_latest_receipt() -> None:
    receipt = EventKind.DELIVERY_RECEIPT_IMMEDIATE
    events = [
        _row(1, EventKind.DELIVERY_RECEIPT_EXPIRED, NOW - 100, message_seq=1),
        _row(2, EventKind.DELIVERY_RECEIPT_DEFERRED, NOW - 50, message_seq=1),
        _row(3, receipt, NOW - 40, message_seq=2, delivered=True),
        _row(4, EventKind.DELIVERY_RECEIPT_REQUESTED, NOW - 30, message_seq=3),
        _row(5, receipt, NOW - 20, message_seq="not a number", delivered=False),
        _row(6, EventKind.CHAT, NOW - 10, message_seq=9),
        _row(7, EventKind.DELIVERY_RECEIPT_EXPIRED, NOW - 9000, message_seq=4),
    ]
    # A receipt still pending is not an acknowledgement: unknown until it resolves.
    acknowledged = _check(events, "message_acknowledged")
    assert (acknowledged.state, acknowledged.detail, acknowledged.history) == (
        UNKNOWN,
        "1 receipt(s) still pending",
        1,
    )
    resolved = _check(events[:3], "message_acknowledged")
    assert (resolved.state, resolved.detail) == (OK, None)
    expired = _check(
        [*events, _row(8, EventKind.DELIVERY_RECEIPT_EXPIRED, NOW - 5, message_seq=5)],
        "message_acknowledged",
    )
    assert (expired.state, expired.detail) == (FAILED, "1 message(s) expired or undelivered")
    nothing = _check([events[-1]], "message_acknowledged")
    assert (nothing.state, nothing.history) == (NOT_APPLICABLE, 1)


def test_task_outcomes_need_inquiry_only_when_unknown_and_recent() -> None:
    events = [
        _row(1, EventKind.CLAIM, NOW - 300, task_id="t-done", epoch=1),
        _declared(2, NOW - 290, "t-done", "op-1"),
        _verified(3, NOW - 280, "t-done", "op-1", "observed", "verified"),
        _declared(4, NOW - 270, "t-absent", "op-2"),
        _verified(5, NOW - 260, "t-absent", "op-2", "absent", "not_verified"),
        _declared(6, NOW - 9000, "t-old", "op-3"),
        _row(7, EventKind.CHAT, NOW - 10, text="no task here"),
    ]
    known = _check(events, "task_outcome")
    assert (known.state, known.history, known.evidence_at) == (OK, 1, NOW - 260)
    pending = _check([*events, _declared(8, NOW - 5, "t-new", "op-4")], "task_outcome")
    assert (pending.state, pending.detail) == (
        FAILED,
        "1 task(s) with an unknown outcome need inquiry",
    )
    self_verified = _check(
        [
            *events,
            _declared(8, NOW - 8, "t-self", "op-5"),
            _verified(9, NOW - 5, "t-self", "op-5", "observed", "verified", sender="PROJ/worker"),
        ],
        "task_outcome",
    )
    assert (self_verified.state, self_verified.detail) == (
        FAILED,
        "1 task(s) with an unknown outcome need inquiry",
    )
    old_only = _check([events[5]], "task_outcome")
    assert (old_only.state, old_only.history) == (NOT_APPLICABLE, 1)


def _config(tmp_path: Path) -> Path:
    document = {
        "version": 2,
        "local_id": "fleet-a",
        "state_dir": str(tmp_path / "state"),
        "licence_file": "l.json",
        "licence_trust_store": "t.json",
        "scheduler": {
            "max_concurrency": 1,
            "max_pages": 1,
            "max_events": 1,
            "max_peer_seconds": 1.0,
        },
        "peers": [{"id": "hub-a", "uri": "ws://127.0.0.1:1", "interval": 1, "limit": 1}],
    }
    path = tmp_path / "fleet.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_an_unreadable_mirror_is_unknown_and_a_bad_window_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = load_fleet_config(_config(tmp_path))
    report = OpsReport(generated_at=NOW, local_id="fleet-a")

    def broken(_state_dir: object) -> tuple[HubEvent, ...]:
        raise JournalIntegrityError("segment digest mismatch")

    monkeypatch.setattr(ops_mirror, "mirrored_events", broken)
    checks = with_mirror_checks(report, config).checks
    assert {check.state for check in checks} == {UNKNOWN}
    assert checks[0].detail == "the mirror could not be read: JournalIntegrityError"
    with pytest.raises(ValueError, match="positive finite"):
        with_mirror_checks(report, config, window=0)


def test_ops_reads_a_real_mirror_and_reports_every_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _config(tmp_path)
    state = tmp_path / "state"
    now = time.time()
    rows = [
        StoredEvent(1, now - 60, EventKind.MAILBOX_WATERMARK, {"agent": "PROJ/a"}),
        StoredEvent(2, now - 50, EventKind.DELIVERY_RECEIPT_EXPIRED, {"message_seq": 3}),
        StoredEvent(
            3,
            now - 40,
            EventKind.OPERATION_DECLARED,
            {
                "task_id": "t1",
                "operation_id": "op",
                "snapshot_epoch": 1,
            },
        ),
    ]
    PeerJournal(state).append_events("hub-a", rows)
    write_status(
        state, SyncStatus("fleet-a", now, [PeerSyncStatus("hub-a", 3, now, caught_up=True)])
    )
    code = cli.main(["ops", "--config", str(config), "--json"])
    document = json.loads(capsys.readouterr().out)
    states = {(c["name"], c["peer_id"]): c["state"] for c in document["checks"]}
    assert code == 1 and document["state"] == FAILED
    assert states[("participant_reachable", "hub-a")] == OK
    assert states[("message_acknowledged", "hub-a")] == FAILED
    assert states[("task_outcome", "hub-a")] == FAILED
    assert states[("replication_fresh", "hub-a")] == OK
    assert cli.main(["ops", "--config", str(config), "--window", "-1"]) == 2


def test_a_receipt_read_out_of_order_does_not_replace_a_later_one() -> None:
    later = _row(2, EventKind.DELIVERY_RECEIPT_DEFERRED, NOW - 10, message_seq=1)
    earlier = _row(1, EventKind.DELIVERY_RECEIPT_EXPIRED, NOW - 20, message_seq=1)
    assert _check([later, earlier], "message_acknowledged").state == OK


def test_a_later_journaled_resolution_wins_over_an_earlier_clock() -> None:
    # Core reopens an immediate non-delivery and settles it later; after a clock step
    # back, the settlement's wall-clock time is earlier, but its sequence is later.
    events = [
        _row(10, EventKind.DELIVERY_RECEIPT_IMMEDIATE, NOW - 10, message_seq=3, delivered=False),
        _row(11, EventKind.DELIVERY_RECEIPT_DEFERRED, NOW - 20, message_seq=3),
    ]
    settled = _check(events, "message_acknowledged")
    assert (settled.state, settled.evidence_at) == (OK, NOW - 20)
    shuffled = _check(list(reversed(events)), "message_acknowledged")
    assert shuffled.state == OK
    assert _check(events[:1], "message_acknowledged").state == FAILED


def test_an_effect_verified_absent_stays_known_after_a_later_claim_fences_it() -> None:
    events = [
        _row(1, EventKind.CLAIM, NOW - 300, task_id="t-fenced", epoch=1),
        _declared(2, NOW - 290, "t-fenced", "op-f"),
        _verified(3, NOW - 280, "t-fenced", "op-f", "absent", "not_verified"),
        _row(4, EventKind.CLAIM, NOW - 270, task_id="t-fenced", epoch=2),
    ]
    outcome = _check(events, "task_outcome")
    assert (outcome.state, outcome.evidence_at) == (OK, NOW - 280)
    undeclared = [*events, _verified(5, NOW - 260, "t-open", "op-o", "unknown", "not_checked")]
    assert _check(undeclared, "task_outcome").state == FAILED


def test_ops_through_a_real_mirror_keeps_unresolved_evidence_unknown_and_order_causal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _config(tmp_path)
    state = tmp_path / "state"
    now = time.time()
    immediate, deferred = EventKind.DELIVERY_RECEIPT_IMMEDIATE, EventKind.DELIVERY_RECEIPT_DEFERRED
    rows = [
        StoredEvent(1, now - 7200, EventKind.CLAIM, {"task_id": "t-f", "epoch": 1}),
        StoredEvent(2, now - 60, immediate, {"message_seq": 4, "delivered": False}),
        StoredEvent(3, now - 90, deferred, {"message_seq": 4}),  # clock stepped back
        StoredEvent(4, now - 50, EventKind.DELIVERY_RECEIPT_REQUESTED, {"message_seq": 5}),
        StoredEvent(
            5,
            now - 40,
            EventKind.OPERATION_DECLARED,
            {
                "task_id": "t-f",
                "operation_id": "op-f",
                "sender": "PROJ/worker",
                "snapshot_epoch": 1,
            },
        ),
        StoredEvent(
            6,
            now - 30,
            EventKind.OPERATION_VERIFIED,
            {
                "task_id": "t-f",
                "operation_id": "op-f",
                "sender": "OTHER/checker",
                "effect": "absent",
                "result": "not_verified",
            },
        ),
    ]
    PeerJournal(state).append_events("hub-a", rows)
    PeerJournal(state).append_events(
        "hub-a", [StoredEvent(7, now - 20, EventKind.CLAIM, {"task_id": "t-f", "epoch": 2})]
    )
    write_status(
        state, SyncStatus("fleet-a", now, [PeerSyncStatus("hub-a", 7, now, caught_up=True)])
    )
    code = cli.main(["ops", "--config", str(config), "--json"])
    document = json.loads(capsys.readouterr().out)
    checks = {(c["name"], c["peer_id"]): c for c in document["checks"]}
    assert checks[("task_outcome", "hub-a")]["state"] == OK  # verified absent, then fenced
    assert checks[("message_acknowledged", "hub-a")]["state"] == UNKNOWN  # message 5 pending
    assert checks[("message_acknowledged", "hub-a")]["detail"] == "1 receipt(s) still pending"
    assert checks[("participant_reachable", "hub-a")]["state"] == OK  # the fencing claim
    assert (code, document["state"]) == (1, UNKNOWN)


def test_ops_mirror_tracks_stop_activity_excludes_hub_timers_and_reads_stop_readbacks() -> None:
    attempt_id = "12" * 16
    digest = "34" * 32
    from synapse_channel.core.attempt_markers import AttemptMarker

    marker = AttemptMarker("op-stop", attempt_id, digest)
    # Participant-sent stop/level rows count as activity; hub-emitted stop_state / trigger do not
    assert (
        _check(
            [_row(1, EventKind.OPERATION_STOPPED, NOW - 10, scope="installation")],
            "participant_reachable",
        ).state
        == OK
    )
    assert (
        _check(
            [_row(1, EventKind.OPERATION_LEVEL, NOW - 10, scope="installation")],
            "participant_reachable",
        ).state
        == OK
    )
    assert (
        _check([_row(1, EventKind.OPERATION_STOP_STATE, NOW - 10)], "participant_reachable").state
        == NOT_APPLICABLE
    )
    assert (
        _check([_row(1, EventKind.OPERATION_TRIGGER, NOW - 10)], "participant_reachable").state
        == NOT_APPLICABLE
    )

    # Scope stop recorded both before a later task and after an existing task propagates to both
    events = [
        _row(1, EventKind.OPERATION_STOPPED, NOW - 100, scope="installation"),
        _row(
            2,
            EventKind.OPERATION_DECLARED,
            NOW - 90,
            task_id="t-applied",
            operation_id="op-stop",
            sender="PROJ/worker",
            effect="git_publication",
            intent_sha256=digest,
            snapshot_epoch=1,
        ),
        _row(
            3,
            EventKind.OPERATION_STOPPED,
            NOW - 80,
            scope="operation:op-stop",
            listed=[{"operation_id": "op-stop", "attempt_id": attempt_id}],
        ),
        _row(
            4,
            EventKind.OPERATION_STOP_READBACK,
            NOW - 70,
            task_id="t-applied",
            operation_id="op-stop",
            sender="REC/sealer",
            stop_seq=3,
            attempt_id=attempt_id,
            result="applied",
            marker_ref=marker.ref,
            object_format="sha1",
            marker_object=marker.objects("sha1").applied,
        ),
        _verified(5, NOW - 60, "t-applied", "op-stop", "absent", "not_verified"),
    ]
    # Applied marker read-back + absent check is a disagreement -> unknown outcome -> FAILED
    disagreement = _check(events, "task_outcome")
    assert (disagreement.state, disagreement.detail) == (
        FAILED,
        "1 task(s) with an unknown outcome need inquiry",
    )


def test_a_malformed_stop_before_a_later_task_holds_that_task_unknown() -> None:
    """A stop with no scope, recorded before the task, holds every later task unknown."""
    events = [
        _row(1, EventKind.OPERATION_STOPPED, NOW - 30),
        _declared(2, NOW - 20, "t-later", "op-later"),
        _verified(3, NOW - 10, "t-later", "op-later", "absent", "not_verified"),
    ]
    outcome = _check(events, "task_outcome")
    assert (outcome.state, outcome.detail) == (
        FAILED,
        "1 task(s) with an unknown outcome need inquiry",
    )


def test_a_listed_unsealable_readback_after_declaration_stays_resolved() -> None:
    """A stop after the declaration makes its listed unsealable read-back well formed."""
    attempt_id = "12" * 16
    events = [
        _declared(1, NOW - 40, "t-held", "op-held"),
        _row(
            2,
            EventKind.OPERATION_STOPPED,
            NOW - 30,
            scope="operation:op-held",
            listed=[{"operation_id": "op-held", "attempt_id": attempt_id}],
        ),
        _row(
            3,
            EventKind.OPERATION_STOP_READBACK,
            NOW - 20,
            task_id="t-held",
            operation_id="op-held",
            stop_seq=2,
            attempt_id=attempt_id,
            result="unsealable",
        ),
        _verified(4, NOW - 10, "t-held", "op-held", "absent", "not_verified"),
    ]
    assert _check(events, "task_outcome").state == OK
