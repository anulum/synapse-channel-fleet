# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — marker-bound attempt reconciliation parity
"""Marker-bearing verifications bind to one attempt and survive out-of-order end records."""

from __future__ import annotations

import itertools
import json
from pathlib import Path

import pytest
from synapse_channel.core.attempt_markers import AttemptMarker
from synapse_channel.core.event_row_mac import load_or_create_row_mac_key, row_mac_key_path
from synapse_channel.core.persistence import EventStore
from synapse_channel.federation_api import HubEvent

from journal_test_support import event
from synapse_fleet.cli import main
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
from synapse_fleet.peer_journal import PeerJournal

Row = tuple[str, dict[str, object]]

_OP = "op-git"
_A1 = "aa" * 16
_A2 = "bb" * 16
_DIGEST = "ef" * 32
_M1 = AttemptMarker(_OP, _A1, _DIGEST)
_M2 = AttemptMarker(_OP, _A2, _DIGEST)
_PEER = PeerView(cursors=((10, 10),))


def _rows(*rows: Row) -> OperationFacts:
    facts = OperationFacts()
    for seq, (kind, payload) in enumerate(rows, start=1):
        collect(kind, seq, payload, facts)
    return facts


def _claim() -> Row:
    return ("claim", {"task_id": "T", "owner": "P/worker", "epoch": 1, "ownership_epoch": 1})


def _declared(
    *,
    operation_id: str = _OP,
    intent_sha256: str | None = _DIGEST,
) -> Row:
    payload: dict[str, object] = {
        "task_id": "T",
        "operation_id": operation_id,
        "sender": "P/worker",
        "effect": "git_publication",
        "snapshot_epoch": 1,
    }
    if intent_sha256 is not None:
        payload["intent_sha256"] = intent_sha256
    return ("operation_declared", payload)


def _opened(
    attempt_id: str = _A1,
    *,
    operation_id: str = _OP,
    executor: str = "P/worker",
) -> Row:
    return (
        "operation_attempt_answered",
        {
            "task_id": "T",
            "operation_id": operation_id,
            "sender": executor,
            "answer": "approved_fresh",
            "attempt_id": attempt_id,
        },
    )


def _outcome(
    *,
    operation_id: str = _OP,
    executor: str = "P/worker",
    state: str = "confirmed_failed",
) -> Row:
    return (
        "operation_outcome",
        {
            "task_id": "T",
            "operation_id": operation_id,
            "sender": executor,
            "state": state,
            "boundary": "worker_process",
        },
    )


def _seal(attempt_id: str = _A1, *, operation_id: str = _OP) -> Row:
    return (
        "operation_sealed",
        {
            "task_id": "T",
            "operation_id": operation_id,
            "sender": "Q/sealer",
            "attempt_id": attempt_id,
        },
    )


def _stopped(attempt_id: str = _A1, *, operation_id: str = _OP) -> Row:
    return (
        "operation_stopped",
        {
            "scope": f"operation:{operation_id}",
            "listed": [{"operation_id": operation_id, "attempt_id": attempt_id}],
        },
    )


def _resumed(*, operation_id: str = _OP) -> Row:
    return ("operation_resumed", {"scope": f"operation:{operation_id}"})


def _readback(
    stop_seq: int,
    result: str,
    marker: AttemptMarker,
    *,
    object_format: str = "sha256",
) -> Row:
    objects = marker.objects(object_format)
    marker_object = objects.sealed if result == READBACK_SEALED else objects.applied
    return (
        "operation_stop_readback",
        {
            "task_id": "T",
            "operation_id": marker.operation_id,
            "stop_seq": stop_seq,
            "attempt_id": marker.attempt_id,
            "result": result,
            "marker_ref": marker.ref,
            "object_format": object_format,
            "marker_object": marker_object,
        },
    )


def _verified(
    effect: str,
    result: str,
    *,
    operation_id: str = _OP,
    sender: str = "Q/checker",
    evidence: object = None,
    include_evidence: bool = True,
) -> Row:
    payload: dict[str, object] = {
        "task_id": "T",
        "operation_id": operation_id,
        "sender": sender,
        "verifier": "git_marker",
        "effect": effect,
        "result": result,
        "observation": "checked marker",
    }
    if include_evidence:
        payload["evidence"] = evidence
    return ("operation_verified", payload)


def _marker_blob(marker: AttemptMarker, kind: str, object_format: str) -> str:
    objects = marker.objects(object_format)
    return objects.sealed if kind == READBACK_SEALED else objects.applied


def _state(facts: OperationFacts, attempt_id: str = _A1, operation_id: str = _OP) -> AttemptState:
    matches = [
        item for item in attempt_states(facts, operation_id) if item.attempt_id == attempt_id
    ]
    assert len(matches) == 1
    return matches[0]


@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
@pytest.mark.parametrize("marker_kind", [READBACK_SEALED, READBACK_APPLIED])
def test_marker_verification_before_outcome_stays_open_then_reconciles_on_outcome(
    object_format: str, marker_kind: str
) -> None:
    """Marker observation before outcome keeps the attempt open until outcome ends it."""
    blob = _marker_blob(_M1, marker_kind, object_format)
    before = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _verified("absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": blob}),
    )
    open_state = _state(before)
    assert open_state == AttemptState(
        attempt_id=_A1,
        executor="P/worker",
        seq=3,
        ended=False,
        sealed=False,
        applied=False,
        reconciled=False,
    )
    open_verdict = decide(before, _PEER)
    assert open_verdict is not None
    assert open_verdict[0] == "UNKNOWN_INQUIRE"
    assert "neither sealed nor reconciled" in open_verdict[2]

    after = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _verified("absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": blob}),
        _outcome(),
    )
    ended_state = _state(after)
    assert ended_state.ended is True
    assert ended_state.sealed is False
    assert ended_state.applied is False
    assert ended_state.reconciled is True
    ended_verdict = decide(after, _PEER)
    assert ended_verdict is not None
    assert ended_verdict[0] == "SAFE_TO_RETRY"


@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
def test_marker_verification_before_seal_record_reconciles_when_sealed(object_format: str) -> None:
    """Marker observation recorded before operation_sealed reconciles when the seal arrives."""
    blob = _marker_blob(_M1, READBACK_SEALED, object_format)
    facts = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _verified("absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": blob}),
        _seal(_A1),
    )
    state = _state(facts)
    assert state.ended is True
    assert state.sealed is True
    assert state.applied is False
    assert state.reconciled is True
    verdict = decide(facts, _PEER)
    assert verdict is not None
    assert verdict[0] == "SAFE_TO_RETRY"


@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
def test_marker_verification_before_sealed_stop_readback_reconciles_on_readback(
    object_format: str,
) -> None:
    """Marker observation recorded before a sealed stop read-back reconciles on the read-back."""
    blob = _marker_blob(_M1, READBACK_SEALED, object_format)
    stopped = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _stopped(_A1),
        _verified("absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": blob}),
        _readback(4, READBACK_SEALED, _M1, object_format=object_format),
    )
    state = _state(stopped)
    assert state.ended is True
    assert state.sealed is True
    assert state.applied is False
    assert state.reconciled is True
    stopped_verdict = decide(stopped, _PEER)
    assert stopped_verdict is not None
    assert stopped_verdict[0] == "UNKNOWN_INQUIRE"
    assert "stopped" in stopped_verdict[2]

    resumed = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _stopped(_A1),
        _verified("absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": blob}),
        _readback(4, READBACK_SEALED, _M1, object_format=object_format),
        _resumed(),
    )
    resumed_verdict = decide(resumed, _PEER)
    assert resumed_verdict is not None
    assert resumed_verdict[0] == "SAFE_TO_RETRY"


@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
def test_marker_verification_before_applied_stop_readback_reconciles_and_blocks_retry(
    object_format: str,
) -> None:
    """Applied read-back after marker observation reconciles the attempt and never allows retry."""
    blob = _marker_blob(_M1, READBACK_APPLIED, object_format)

    absent_before = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _stopped(_A1),
        _verified("absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": blob}),
    )
    assert _state(absent_before).ended is False
    assert _state(absent_before).reconciled is False

    absent_after = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _stopped(_A1),
        _verified("absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": blob}),
        _readback(4, READBACK_APPLIED, _M1, object_format=object_format),
        _resumed(),
    )
    absent_state = _state(absent_after)
    assert absent_state.ended is True
    assert absent_state.applied is True
    assert absent_state.sealed is False
    assert absent_state.reconciled is True
    absent_verdict = decide(absent_after, _PEER)
    assert absent_verdict is not None
    assert absent_verdict[0] == "UNKNOWN_INQUIRE"
    assert "disagree" in absent_verdict[2]
    retry_verdict = _retry(absent_after, _PEER)
    assert retry_verdict[0] == "UNKNOWN_INQUIRE"
    assert retry_verdict[2] == f"attempt {_A1} of {_OP} is applied"

    observed_verified = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _stopped(_A1),
        _verified("observed", "verified", evidence={"attempt_id": _A1, "marker_object": blob}),
        _readback(4, READBACK_APPLIED, _M1, object_format=object_format),
        _resumed(),
    )
    verified_state = _state(observed_verified)
    assert verified_state.ended is True
    assert verified_state.applied is True
    assert verified_state.reconciled is True
    verified_verdict = decide(observed_verified, _PEER)
    assert verified_verdict is not None
    assert verified_verdict[0] == "ALREADY_HAPPENED"

    observed_partial = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _stopped(_A1),
        _verified("observed", "not_verified", evidence={"attempt_id": _A1, "marker_object": blob}),
        _readback(4, READBACK_APPLIED, _M1, object_format=object_format),
        _resumed(),
    )
    partial_state = _state(observed_partial)
    assert partial_state.ended is True
    assert partial_state.applied is True
    assert partial_state.reconciled is True
    partial_verdict = decide(observed_partial, _PEER)
    assert partial_verdict is not None
    assert partial_verdict[0] == "UNKNOWN_INQUIRE"


def test_marker_verification_permutations_yield_identical_state_and_verdict() -> None:
    """Every order of seal, read-back, and marker verification yields the same state and verdict."""
    blob = _marker_blob(_M1, READBACK_SEALED, "sha256")
    tail_rows = [
        _seal(_A1),
        _readback(4, READBACK_SEALED, _M1, object_format="sha256"),
        _verified("absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": blob}),
    ]
    for order in itertools.permutations(tail_rows):
        facts = _rows(_claim(), _declared(), _opened(_A1), _stopped(_A1), *order, _resumed())
        assert _state(facts) == AttemptState(
            attempt_id=_A1,
            executor="P/worker",
            seq=3,
            ended=True,
            sealed=True,
            applied=False,
            reconciled=True,
        )
        verdict = decide(facts, _PEER)
        assert verdict is not None
        assert verdict[0] == "SAFE_TO_RETRY"

    outcome_first = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _outcome(),
        _verified("absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": blob}),
    )
    verify_first = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _verified("absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": blob}),
        _outcome(),
    )
    assert _state(outcome_first) == _state(verify_first)
    verdict_outcome_first = decide(outcome_first, _PEER)
    verdict_verify_first = decide(verify_first, _PEER)
    assert verdict_outcome_first is not None
    assert verdict_verify_first is not None
    assert verdict_outcome_first[0] == verdict_verify_first[0] == "SAFE_TO_RETRY"


def test_delayed_marker_for_earlier_attempt_does_not_reconcile_later_attempt() -> None:
    """A marker-bearing verification for attempt 1 never reconciles an ended attempt 2."""
    blob_a1 = _marker_blob(_M1, READBACK_SEALED, "sha256")
    facts = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _outcome(),
        _opened(_A2),
        _outcome(),
        _verified(
            "absent",
            "not_verified",
            evidence={"attempt_id": _A1, "marker_object": blob_a1},
        ),
    )
    assert _state(facts, _A1).reconciled is True
    assert _state(facts, _A2).reconciled is False
    verdict = decide(facts, _PEER)
    assert verdict is not None
    assert verdict[0] == "UNKNOWN_INQUIRE"
    assert f"attempt {_A2} of {_OP} is neither sealed nor reconciled" == verdict[2]


def test_pre_attempt_id_marker_row_matches_unique_attempt_without_touching_sibling() -> None:
    """A marker verification omitting attempt_id still binds uniquely to its own attempt."""
    blob_a1 = _marker_blob(_M1, READBACK_APPLIED, "sha1")
    facts = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _outcome(),
        _opened(_A2),
        _outcome(),
        _verified("absent", "not_verified", evidence={"marker_object": blob_a1}),
    )
    assert _state(facts, _A1).reconciled is True
    assert _state(facts, _A2).reconciled is False
    verdict = decide(facts, _PEER)
    assert verdict is not None
    assert verdict[0] == "UNKNOWN_INQUIRE"
    assert f"attempt {_A2} of {_OP} is neither sealed nor reconciled" == verdict[2]


def test_marker_before_attempt_opens_reconciles_nothing_later() -> None:
    """A marker row recorded before the attempt opens is mismatched and does not pre-reconcile."""
    blob = _marker_blob(_M1, READBACK_SEALED, "sha256")
    facts = _rows(
        _claim(),
        _declared(),
        _verified("absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": blob}),
        _opened(_A1),
        _outcome(),
    )
    state = _state(facts, _A1)
    assert state.ended is True
    assert state.reconciled is False
    verdict = decide(facts, _PEER)
    assert verdict is not None
    assert verdict[0] == "UNKNOWN_INQUIRE"


def test_present_attempt_id_with_other_attempts_marker_reconciles_neither() -> None:
    """When attempt_id is present, a marker belonging to another attempt reconciles neither."""
    blob_a2 = _marker_blob(_M2, READBACK_SEALED, "sha256")
    facts = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _outcome(),
        _opened(_A2),
        _outcome(),
        _verified(
            "absent",
            "not_verified",
            evidence={"attempt_id": _A1, "marker_object": blob_a2},
        ),
    )
    assert _state(facts, _A1).reconciled is False
    assert _state(facts, _A2).reconciled is False
    verdict = decide(facts, _PEER)
    assert verdict is not None
    assert verdict[0] == "UNKNOWN_INQUIRE"


@pytest.mark.parametrize("bad_attempt_id", ["cc" * 16, "", 7])
def test_present_unknown_or_non_string_attempt_id_reconciles_nothing(
    bad_attempt_id: object,
) -> None:
    """An explicit attempt_id that names no opened attempt fails closed without fallback."""
    blob_a1 = _marker_blob(_M1, READBACK_SEALED, "sha256")
    facts = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _outcome(),
        _verified(
            "absent",
            "not_verified",
            evidence={"attempt_id": bad_attempt_id, "marker_object": blob_a1},
        ),
    )
    assert _state(facts, _A1).reconciled is False
    verdict = decide(facts, _PEER)
    assert verdict is not None
    assert verdict[0] == "UNKNOWN_INQUIRE"


@pytest.mark.parametrize("result", ["not_verified", "verified"])
def test_sealed_marker_with_observed_effect_is_mismatched_and_reconciles_nothing(
    result: str,
) -> None:
    """A sealed marker blob paired with effect=observed never reconciles any attempt."""
    blob_sealed = _marker_blob(_M1, READBACK_SEALED, "sha256")

    after_end = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _outcome(),
        _verified(
            "observed",
            result,
            evidence={"attempt_id": _A1, "marker_object": blob_sealed},
        ),
    )
    assert _state(after_end, _A1).reconciled is False

    before_end = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _verified(
            "observed",
            result,
            evidence={"attempt_id": _A1, "marker_object": blob_sealed},
        ),
        _outcome(),
    )
    assert _state(before_end, _A1).reconciled is False
    verdict = decide(before_end, _PEER)
    assert verdict is not None
    if result == "verified":
        assert verdict[0] == "ALREADY_HAPPENED"
    else:
        assert verdict[0] == "UNKNOWN_INQUIRE"


@pytest.mark.parametrize(
    ("operation_id", "intent_sha256", "attempt_id", "marker_object"),
    [
        (_OP, _DIGEST, _A1, "00" * 32),
        (_OP, _DIGEST, _A1, "ab" * 10),
        (_OP, _DIGEST, _A1, _marker_blob(_M1, READBACK_SEALED, "sha256").upper()),
        (_OP, _DIGEST, _A1, "   "),
        (_OP, None, _A1, _marker_blob(_M1, READBACK_SEALED, "sha256")),
        (_OP, "not-a-sha256-digest", _A1, _marker_blob(_M1, READBACK_SEALED, "sha256")),
        (_OP, _DIGEST, "not-32-hex", _marker_blob(_M1, READBACK_SEALED, "sha256")),
        ("op/bad", _DIGEST, _A1, _marker_blob(_M1, READBACK_SEALED, "sha256")),
    ],
)
def test_mismatched_marker_has_no_blanket_fallback(
    operation_id: str,
    intent_sha256: str | None,
    attempt_id: str,
    marker_object: str,
) -> None:
    """Any marker_object that fails recomputation reconciles nothing, even when ended."""
    facts = _rows(
        _claim(),
        _declared(operation_id=operation_id, intent_sha256=intent_sha256),
        _opened(attempt_id, operation_id=operation_id),
        _outcome(operation_id=operation_id),
        _verified(
            "absent",
            "not_verified",
            operation_id=operation_id,
            evidence={"attempt_id": attempt_id, "marker_object": marker_object},
        ),
    )
    assert _state(facts, attempt_id, operation_id).reconciled is False
    verdict = decide(facts, _PEER)
    assert verdict is not None
    assert verdict[0] == "UNKNOWN_INQUIRE"


@pytest.mark.parametrize(
    ("include_evidence", "evidence"),
    [
        (False, None),
        (True, None),
        (True, {}),
        (True, {"marker_object": ""}),
        (True, {"marker_object": None}),
        (True, {"marker_object": 42}),
        (True, "not-a-mapping"),
    ],
)
def test_unscoped_verification_preserves_end_first_rule(
    include_evidence: bool, evidence: object
) -> None:
    """Without a non-empty marker_object string, verification reconciles only already-ended rows."""
    before_end = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _verified(
            "absent",
            "not_verified",
            evidence=evidence,
            include_evidence=include_evidence,
        ),
        _outcome(),
    )
    assert _state(before_end, _A1).ended is True
    assert _state(before_end, _A1).reconciled is False
    verdict_before = decide(before_end, _PEER)
    assert verdict_before is not None
    assert verdict_before[0] == "UNKNOWN_INQUIRE"

    after_end = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _outcome(),
        _verified(
            "absent",
            "not_verified",
            evidence=evidence,
            include_evidence=include_evidence,
        ),
    )
    assert _state(after_end, _A1).ended is True
    assert _state(after_end, _A1).reconciled is True
    verdict_after = decide(after_end, _PEER)
    assert verdict_after is not None
    assert verdict_after[0] == "SAFE_TO_RETRY"


def test_declarer_marker_verification_is_ignored() -> None:
    """The declarer's own verification never reconciles, even with a valid marker blob."""
    blob = _marker_blob(_M1, READBACK_SEALED, "sha256")
    facts = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _verified(
            "absent",
            "not_verified",
            sender="P/worker",
            evidence={"attempt_id": _A1, "marker_object": blob},
        ),
        _outcome(),
        _verified(
            "absent",
            "not_verified",
            sender="P/worker",
            evidence={"attempt_id": _A1, "marker_object": blob},
        ),
    )
    assert _state(facts, _A1).ended is True
    assert _state(facts, _A1).reconciled is False
    verdict = decide(facts, _PEER)
    assert verdict is not None
    assert verdict[0] == "UNKNOWN_INQUIRE"


def test_incident_timeline_cli_and_ops_mirror_follow_marker_reconciliation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The CLI incident timeline and ops mirror honor marker-bound reconciliation end to end."""
    state_dir = tmp_path / "state"
    PeerJournal(state_dir).append_events("hub-b", [event(1)])

    def run_cli(name: str, rows: list[Row]) -> dict[str, object]:
        journal = tmp_path / f"{name}.db"
        store = EventStore(journal)
        try:
            key = load_or_create_row_mac_key(
                row_mac_key_path(journal), current_max_seq=0, log_has_macs=False
            )
            assert store.enable_row_mac(key) == ()
            for kind, payload in rows:
                store.append(kind, payload, ts=1_700_000_000.0)
        finally:
            store.close()
        assert (
            main(
                [
                    "incident",
                    "timeline",
                    str(journal),
                    "--task",
                    "T",
                    "--state-dir",
                    str(state_dir),
                    "--peer-id",
                    "hub-b",
                    "--json",
                ]
            )
            == 0
        )
        parsed = json.loads(capsys.readouterr().out)
        verdict = parsed["verdicts"][0]
        assert isinstance(verdict, dict)
        return verdict

    def run_mirror(rows: list[Row]) -> str:
        events = [
            HubEvent(hub_id="hub-b", seq=seq, ts=1.0, kind=kind, payload=payload)
            for seq, (kind, payload) in enumerate(rows, start=1)
        ]
        return _outcomes("hub-b", events, 0.0).state

    sealed_a1 = _marker_blob(_M1, READBACK_SEALED, "sha256")
    applied_a1 = _marker_blob(_M1, READBACK_APPLIED, "sha256")

    # 1. Marker verification before outcome reconciles on outcome -> SAFE_TO_RETRY.
    pre_outcome = [
        _claim(),
        _declared(),
        _opened(_A1),
        _verified(
            "absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": sealed_a1}
        ),
        _outcome(),
    ]
    assert run_cli("pre_outcome", pre_outcome)["verdict"] == "SAFE_TO_RETRY"
    assert run_mirror(pre_outcome) == OK

    # 2. Delayed A1 marker after A2 ended leaves A2 unreconciled -> UNKNOWN_INQUIRE.
    delayed_a1 = [
        _claim(),
        _declared(),
        _opened(_A1),
        _outcome(),
        _opened(_A2),
        _outcome(),
        _verified(
            "absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": sealed_a1}
        ),
    ]
    delayed_verdict = run_cli("delayed_a1", delayed_a1)
    assert delayed_verdict["verdict"] == "UNKNOWN_INQUIRE"
    assert f"attempt {_A2} of {_OP} is neither sealed nor reconciled" == delayed_verdict["evidence"]
    assert effect_unknown(_rows(*delayed_a1)) is False
    assert run_mirror(delayed_a1) == OK

    # 3. Applied marker before applied read-back -> disagree -> UNKNOWN_INQUIRE / FAILED.
    applied_absent = [
        _claim(),
        _declared(),
        _opened(_A1),
        _stopped(_A1),
        _verified(
            "absent",
            "not_verified",
            evidence={"attempt_id": _A1, "marker_object": applied_a1},
        ),
        _readback(4, READBACK_APPLIED, _M1, object_format="sha256"),
        _resumed(),
    ]
    applied_absent_verdict = run_cli("applied_absent", applied_absent)
    assert applied_absent_verdict["verdict"] == "UNKNOWN_INQUIRE"
    assert "disagree" in str(applied_absent_verdict["evidence"])
    assert effect_unknown(_rows(*applied_absent)) is True
    assert run_mirror(applied_absent) == FAILED

    # 4. Applied marker with observed+verified before read-back -> ALREADY_HAPPENED / OK.
    applied_verified = [
        _claim(),
        _declared(),
        _opened(_A1),
        _stopped(_A1),
        _verified(
            "observed",
            "verified",
            evidence={"attempt_id": _A1, "marker_object": applied_a1},
        ),
        _readback(4, READBACK_APPLIED, _M1, object_format="sha256"),
        _resumed(),
    ]
    assert run_cli("applied_verified", applied_verified)["verdict"] == "ALREADY_HAPPENED"
    assert run_mirror(applied_verified) == OK
