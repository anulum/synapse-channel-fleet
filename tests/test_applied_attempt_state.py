# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — an applied stop read-back ends the attempt
"""A recomputed applied read-back ends an attempt without sealing it."""

from __future__ import annotations

from synapse_channel.core.attempt_markers import AttemptMarker
from synapse_channel.federation_api.models import (
    HubEvent,
)

from synapse_fleet.operation_evidence import (
    READBACK_APPLIED,
    READBACK_SEALED,
    AttemptState,
    OperationFacts,
    PeerView,
    _retry,
    attempt_states,
    collect,
    decide,
    effect_unknown,
)
from synapse_fleet.ops_mirror import _outcomes
from synapse_fleet.ops_view import FAILED, OK

_ATTEMPT = "ab" * 16
_DIGEST = "ef" * 32
_MARKER = AttemptMarker("op-git", _ATTEMPT, _DIGEST)
_PEER = PeerView(cursors=((10, 10),))


def _rows(*rows: tuple[str, dict[str, object]]) -> OperationFacts:
    """Collect journal rows in order and return the task's facts."""
    facts = OperationFacts()
    for seq, (kind, payload) in enumerate(rows, start=1):
        collect(kind, seq, payload, facts)
    return facts


def _declared() -> tuple[str, dict[str, object]]:
    """Return one declared git publication with the marker digest."""
    return (
        "operation_declared",
        {
            "task_id": "T",
            "operation_id": "op-git",
            "sender": "P/worker",
            "effect": "git_publication",
            "snapshot_epoch": 1,
            "intent_sha256": _DIGEST,
        },
    )


def _opened() -> tuple[str, dict[str, object]]:
    """Return the fresh attempt the stop will list."""
    return (
        "operation_attempt_answered",
        {
            "task_id": "T",
            "operation_id": "op-git",
            "sender": "P/worker",
            "answer": "approved_fresh",
            "attempt_id": _ATTEMPT,
        },
    )


def _stopped(seq_hint: int) -> tuple[str, dict[str, object]]:
    """Return a stop that lists the open attempt. ``seq_hint`` is unused."""
    del seq_hint
    return (
        "operation_stopped",
        {
            "scope": "operation:op-git",
            "listed": [{"operation_id": "op-git", "attempt_id": _ATTEMPT}],
        },
    )


def _readback(result: str, marker_object: str) -> tuple[str, dict[str, object]]:
    """Return a closing read-back of the stop at sequence 4."""
    return (
        "operation_stop_readback",
        {
            "task_id": "T",
            "operation_id": "op-git",
            "stop_seq": 4,
            "attempt_id": _ATTEMPT,
            "result": result,
            "marker_ref": _MARKER.ref,
            "object_format": "sha256",
            "marker_object": marker_object,
        },
    )


def _applied() -> tuple[str, dict[str, object]]:
    """Return a read-back whose marker recomputes to applied."""
    return _readback(READBACK_APPLIED, _MARKER.objects("sha256").applied)


def _sealed() -> tuple[str, dict[str, object]]:
    """Return a read-back whose marker recomputes to sealed."""
    return _readback(READBACK_SEALED, _MARKER.objects("sha256").sealed)


def _check(effect: str, result: str) -> tuple[str, dict[str, object]]:
    """Return one verification from someone other than the declarer."""
    return (
        "operation_verified",
        {
            "task_id": "T",
            "operation_id": "op-git",
            "sender": "Q/checker",
            "verifier": "file_change",
            "effect": effect,
            "result": result,
            "observation": "branch moved",
        },
    )


def _base() -> list[tuple[str, dict[str, object]]]:
    """Return claim, declaration, the open attempt and the stop that lists it."""
    return [
        ("claim", {"task_id": "T", "owner": "P/worker", "epoch": 1, "ownership_epoch": 1}),
        _declared(),
        _opened(),
        _stopped(4),
    ]


def _state(facts: OperationFacts) -> AttemptState:
    """Return the single recorded attempt."""
    states = attempt_states(facts, "op-git")
    assert len(states) == 1
    return states[0]


def test_an_applied_readback_ends_the_attempt_without_sealing_it() -> None:
    """A silent executor's recomputed applied read-back ends the attempt as applied."""
    facts = _rows(*_base(), _applied())
    assert _state(facts) == AttemptState(
        attempt_id=_ATTEMPT,
        executor="P/worker",
        seq=3,
        ended=True,
        applied=True,
        sealed=False,
        reconciled=False,
    )


def test_an_independent_absent_reconciles_an_applied_attempt_and_stays_an_inquiry() -> None:
    """Absent evidence reconciles the ended attempt and the verdict stays an inquiry."""
    facts = _rows(*_base(), _applied(), _check("absent", "not_verified"))
    state = _state(facts)
    assert state.reconciled is True
    assert state.applied is True
    assert state.sealed is False
    decided = decide(facts, _PEER)
    assert decided is not None
    assert decided[0] == "UNKNOWN_INQUIRE"
    assert "disagree" in decided[2]


def test_a_readback_whose_marker_does_not_recompute_ends_nothing() -> None:
    """The read-back's own claim is ignored when the marker recomputes to something else."""
    claimed = _readback(READBACK_APPLIED, _MARKER.objects("sha256").sealed)
    facts = _rows(*_base(), claimed)
    state = _state(facts)
    assert state.ended is False
    assert state.applied is False
    assert state.sealed is False
    assert facts.operations["op-git"].applied_readbacks == []
    decided = decide(facts, _PEER)
    assert decided is not None and decided[0] == "UNKNOWN_INQUIRE"


def test_a_seal_record_is_not_replaced_by_a_later_applied_readback() -> None:
    """An attempt already sealed by its seal record stays sealed."""
    seal: tuple[str, dict[str, object]] = (
        "operation_sealed",
        {"task_id": "T", "operation_id": "op-git", "attempt_id": _ATTEMPT},
    )
    facts = _rows(*_base(), seal, _applied())
    state = _state(facts)
    assert state.sealed is True
    assert state.applied is False
    assert state.ended is True


def test_sealed_and_applied_do_not_overwrite_each_other() -> None:
    """Whichever closing read-back arrives first keeps the attempt in that state."""
    applied_first = _rows(*_base(), _applied(), _sealed())
    assert _state(applied_first).applied is True
    assert _state(applied_first).sealed is False
    sealed_first = _rows(*_base(), _sealed(), _applied())
    assert _state(sealed_first).sealed is True
    assert _state(sealed_first).applied is False


def test_retry_refuses_an_applied_attempt_even_if_the_effect_verdict_is_set_aside() -> None:
    """The retry guard blocks an applied attempt after the effect check is bypassed."""
    facts = _rows(*_base(), _applied(), _check("absent", "not_verified"))
    verdict, _seq, evidence = _retry(facts, _PEER)
    assert verdict == "UNKNOWN_INQUIRE"
    assert evidence == f"attempt {_ATTEMPT} of op-git is applied"
    assert verdict != "SAFE_TO_RETRY"


def test_timeline_and_ops_keep_the_applied_verdicts() -> None:
    """The timeline and the mirror use the same verdicts as the operation reader."""
    absent = _rows(*_base(), _applied(), _check("absent", "not_verified"))
    verified = _rows(*_base(), _applied(), _check("observed", "verified"))
    absent_decision = decide(absent, _PEER)
    verified_decision = decide(verified, _PEER)
    assert absent_decision is not None and absent_decision[0] == "UNKNOWN_INQUIRE"
    assert verified_decision is not None and verified_decision[0] == "ALREADY_HAPPENED"
    assert effect_unknown(absent) is True
    assert effect_unknown(verified) is False

    def mirror(rows: list[tuple[str, dict[str, object]]]) -> str:
        """Judge the rows the way the mirror's task-outcome check does."""
        events = [
            HubEvent(hub_id="hub-a", seq=seq, ts=1.0, kind=kind, payload=payload)
            for seq, (kind, payload) in enumerate(rows, start=1)
        ]
        return _outcomes("hub-a", events, 0.0).state

    assert mirror([*_base(), _applied(), _check("absent", "not_verified")]) == FAILED
    assert mirror([*_base(), _applied(), _check("observed", "verified")]) == OK
