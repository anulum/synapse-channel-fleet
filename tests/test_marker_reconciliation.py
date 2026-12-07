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
from synapse_channel.federation_api.models import (
    HubEvent,
)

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
    external_effect: str | None = None,
) -> Row:
    payload: dict[str, object] = {
        "task_id": "T",
        "operation_id": operation_id,
        "sender": executor,
        "state": state,
        "boundary": "worker_process",
    }
    if external_effect is not None:
        payload["external_effect"] = external_effect
    return ("operation_outcome", payload)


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
    """The CLI incident timeline and ops mirror honour marker-bound reconciliation end to end."""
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


@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
@pytest.mark.parametrize(
    ("effect", "result"),
    [
        ("absent", "not_verified"),
        ("observed", "verified"),
        ("observed", "not_verified"),
    ],
)
@pytest.mark.parametrize("seal_via", ["seal_record", "stop_readback"])
def test_applied_marker_verification_and_seal_contradict_in_both_orders(
    object_format: str, effect: str, result: str, seal_via: str
) -> None:
    """An applied-blob verification paired with a sealed record contradicts in both orders."""
    applied_blob = _marker_blob(_M1, READBACK_APPLIED, object_format)
    ver = _verified(effect, result, evidence={"attempt_id": _A1, "marker_object": applied_blob})

    if seal_via == "seal_record":
        seal_first = _rows(_claim(), _declared(), _opened(_A1), _seal(_A1), ver)
        ver_first = _rows(_claim(), _declared(), _opened(_A1), ver, _seal(_A1))
        ver_first_then_extra = _rows(_claim(), _declared(), _opened(_A1), ver, _seal(_A1), ver)
        expected_seq = 5
    else:
        rb = _readback(4, READBACK_SEALED, _M1, object_format=object_format)
        seal_first = _rows(_claim(), _declared(), _opened(_A1), _stopped(_A1), rb, ver, _resumed())
        ver_first = _rows(_claim(), _declared(), _opened(_A1), _stopped(_A1), ver, rb, _resumed())
        ver_first_then_extra = _rows(
            _claim(), _declared(), _opened(_A1), _stopped(_A1), ver, rb, ver, _resumed()
        )
        expected_seq = 6

    for facts in (seal_first, ver_first, ver_first_then_extra):
        verdict = decide(facts, _PEER)
        assert verdict == (
            "UNKNOWN_INQUIRE",
            expected_seq,
            f"opposing markers or claims for {_OP} contradict",
        )
        assert effect_unknown(facts) is True
        retry = _retry(facts, _PEER)
        assert retry == (
            "UNKNOWN_INQUIRE",
            expected_seq,
            f"opposing markers or claims for {_OP} contradict",
        )


@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
def test_sealed_marker_verification_and_applied_readback_contradict_in_both_orders(
    object_format: str,
) -> None:
    """A sealed-blob absent verification paired with an applied read-back contradicts."""
    sealed_blob = _marker_blob(_M1, READBACK_SEALED, object_format)
    ver = _verified(
        "absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": sealed_blob}
    )
    rb = _readback(4, READBACK_APPLIED, _M1, object_format=object_format)

    rb_first = _rows(_claim(), _declared(), _opened(_A1), _stopped(_A1), rb, ver, _resumed())
    ver_first = _rows(_claim(), _declared(), _opened(_A1), _stopped(_A1), ver, rb, _resumed())
    ver_first_extra = _rows(
        _claim(), _declared(), _opened(_A1), _stopped(_A1), ver, rb, ver, _resumed()
    )

    for facts in (rb_first, ver_first, ver_first_extra):
        verdict = decide(facts, _PEER)
        assert verdict == (
            "UNKNOWN_INQUIRE",
            6,
            f"opposing markers or claims for {_OP} contradict",
        )
        assert effect_unknown(facts) is True
        retry = _retry(facts, _PEER)
        assert retry == (
            "UNKNOWN_INQUIRE",
            6,
            f"opposing markers or claims for {_OP} contradict",
        )


def test_matching_unscoped_cross_attempt_declarer_and_mismatched_markers_do_not_contradict() -> (
    None
):
    """Non-opposing, unscoped, cross-attempt, declarer and mismatched markers stay clear."""
    sealed_a1 = _marker_blob(_M1, READBACK_SEALED, "sha256")
    applied_a1 = _marker_blob(_M1, READBACK_APPLIED, "sha256")
    applied_a2 = _marker_blob(_M2, READBACK_APPLIED, "sha256")

    # 1. Matching absent + sealed blob against seal record -> SAFE_TO_RETRY.
    matching_sealed = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _seal(_A1),
        _verified(
            "absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": sealed_a1}
        ),
    )
    verdict_matching_sealed = decide(matching_sealed, _PEER)
    assert verdict_matching_sealed is not None
    assert verdict_matching_sealed[0] == "SAFE_TO_RETRY"
    assert matching_sealed.operations[_OP].contradicted_seq is None

    # 2. Matching observed+verified + applied blob against applied read-back -> ALREADY_HAPPENED.
    matching_applied = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _stopped(_A1),
        _readback(4, READBACK_APPLIED, _M1, object_format="sha256"),
        _verified(
            "observed", "verified", evidence={"attempt_id": _A1, "marker_object": applied_a1}
        ),
        _resumed(),
    )
    verdict_matching_applied = decide(matching_applied, _PEER)
    assert verdict_matching_applied is not None
    assert verdict_matching_applied[0] == "ALREADY_HAPPENED"
    assert matching_applied.operations[_OP].contradicted_seq is None

    # 3. Matching absent + applied blob against applied read-back -> disagree, not opposing markers.
    matching_applied_absent = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _stopped(_A1),
        _readback(4, READBACK_APPLIED, _M1, object_format="sha256"),
        _verified(
            "absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": applied_a1}
        ),
        _resumed(),
    )
    verdict_applied_absent = decide(matching_applied_absent, _PEER)
    assert verdict_applied_absent is not None
    assert verdict_applied_absent[0] == "UNKNOWN_INQUIRE"
    assert "verifications of op-git disagree" == verdict_applied_absent[2]
    assert matching_applied_absent.operations[_OP].contradicted_seq is None

    # 4. Unscoped observed+verified on sealed attempt -> ALREADY_HAPPENED, no marker contradiction.
    unscoped_on_sealed = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _seal(_A1),
        _verified("observed", "verified", evidence={}),
    )
    verdict_unscoped = decide(unscoped_on_sealed, _PEER)
    assert verdict_unscoped is not None
    assert verdict_unscoped[0] == "ALREADY_HAPPENED"
    assert unscoped_on_sealed.operations[_OP].contradicted_seq is None

    # 5. Cross-attempt: A1 sealed, A2 applied-blob verified -> no contradiction.
    cross_attempt = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _seal(_A1),
        _opened(_A2),
        _outcome(),
        _verified(
            "absent", "not_verified", evidence={"attempt_id": _A2, "marker_object": applied_a2}
        ),
    )
    verdict_cross = decide(cross_attempt, _PEER)
    assert verdict_cross is not None
    assert verdict_cross[0] == "SAFE_TO_RETRY"
    assert cross_attempt.operations[_OP].contradicted_seq is None

    # 6. Declarer self-verification with opposing applied blob on sealed A1 -> ignored.
    declarer_opposing = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _seal(_A1),
        _verified(
            "observed",
            "verified",
            sender="P/worker",
            evidence={"attempt_id": _A1, "marker_object": applied_a1},
        ),
    )
    assert declarer_opposing.operations[_OP].contradicted_seq is None

    # 7. Sealed blob paired with effect=observed on applied A1 is mismatched -> no contradiction.
    mismatched_sealed_observed = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _stopped(_A1),
        _readback(4, READBACK_APPLIED, _M1, object_format="sha256"),
        _verified("observed", "verified", evidence={"attempt_id": _A1, "marker_object": sealed_a1}),
        _resumed(),
    )
    verdict_mismatched = decide(mismatched_sealed_observed, _PEER)
    assert verdict_mismatched is not None
    assert verdict_mismatched[0] == "ALREADY_HAPPENED"
    assert mismatched_sealed_observed.operations[_OP].contradicted_seq is None

    # 8. Multi-operation task: opposing markers on op-1 override verified op-2.
    multi_op = _rows(
        _claim(),
        _declared(operation_id="op-git"),
        _opened(_A1, operation_id="op-git"),
        _seal(_A1, operation_id="op-git"),
        _verified(
            "observed",
            "verified",
            operation_id="op-git",
            evidence={"attempt_id": _A1, "marker_object": applied_a1},
        ),
        _declared(operation_id="op-2"),
        _verified("observed", "verified", operation_id="op-2", evidence={}),
    )
    assert decide(multi_op, _PEER) == (
        "UNKNOWN_INQUIRE",
        5,
        "opposing markers or claims for op-git contradict",
    )


def test_marker_contradiction_requires_positive_sequence() -> None:
    """Recording an opposing-marker contradiction with seq < 1 raises ValueError."""
    applied_a1 = _marker_blob(_M1, READBACK_APPLIED, "sha256")

    facts_seal_zero = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _verified(
            "absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": applied_a1}
        ),
    )
    with pytest.raises(ValueError, match="positive journal sequence"):
        collect("operation_sealed", 0, _seal(_A1)[1], facts_seal_zero)

    facts_ver_zero = _rows(_claim(), _declared(), _opened(_A1), _seal(_A1))
    with pytest.raises(ValueError, match="positive journal sequence"):
        collect(
            "operation_verified",
            0,
            _verified(
                "absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": applied_a1}
            )[1],
            facts_ver_zero,
        )


def test_duplicate_attempt_id_binds_marker_to_first_attempt_object_only() -> None:
    """Remembered marker state is keyed by attempt object, matching Core even on duplicate ids."""
    sealed_a1 = _marker_blob(_M1, READBACK_SEALED, "sha256")
    applied_a1 = _marker_blob(_M1, READBACK_APPLIED, "sha256")

    # Two opened attempts sharing _A1: marker verification binds only to the first object.
    facts = _rows(
        _claim(),
        _declared(),
        _opened(_A1, executor="P/worker-1"),
        _opened(_A1, executor="P/worker-2"),
        _verified(
            "absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": sealed_a1}
        ),
        _outcome(executor="P/worker-2"),
    )
    states = attempt_states(facts, _OP)
    assert len(states) == 2
    assert states[0].ended is False
    assert states[0].reconciled is False
    assert states[1].ended is True
    assert states[1].reconciled is False
    verdict = decide(facts, _PEER)
    assert verdict is not None
    assert verdict[0] == "UNKNOWN_INQUIRE"

    collect("operation_outcome", 7, _outcome(executor="P/worker-1")[1], facts)
    states_after = attempt_states(facts, _OP)
    assert states_after[0].ended is True
    assert states_after[0].reconciled is True
    assert states_after[1].reconciled is False

    # Opposing-marker tracking also stays bound to the first object only:
    # first object gets verified_applied and ends via outcome (unsealed);
    # second object is still open and gets sealed -> no contradiction on the second object.
    no_cross_obj = _rows(
        _claim(),
        _declared(),
        _opened(_A1, executor="P/worker-1"),
        _opened(_A1, executor="P/worker-2"),
        _verified(
            "absent", "not_verified", evidence={"attempt_id": _A1, "marker_object": applied_a1}
        ),
        _outcome(executor="P/worker-1"),
        _seal(_A1),
    )
    assert no_cross_obj.operations[_OP].contradicted_seq is None


def test_incident_timeline_cli_and_ops_mirror_surface_opposing_marker_contradictions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The CLI incident timeline and ops mirror fail closed on opposing marker contradictions."""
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

    applied_a1 = _marker_blob(_M1, READBACK_APPLIED, "sha256")
    sealed_a1 = _marker_blob(_M1, READBACK_SEALED, "sha256")

    cases: list[tuple[str, list[Row], int]] = [
        (
            "verified_applied_then_seal",
            [
                _claim(),
                _declared(),
                _opened(_A1),
                _verified(
                    "observed",
                    "verified",
                    evidence={"attempt_id": _A1, "marker_object": applied_a1},
                ),
                _seal(_A1),
            ],
            5,
        ),
        (
            "seal_then_absent_applied",
            [
                _claim(),
                _declared(),
                _opened(_A1),
                _seal(_A1),
                _verified(
                    "absent",
                    "not_verified",
                    evidence={"attempt_id": _A1, "marker_object": applied_a1},
                ),
            ],
            5,
        ),
        (
            "sealed_blob_then_applied_readback",
            [
                _claim(),
                _declared(),
                _opened(_A1),
                _stopped(_A1),
                _verified(
                    "absent",
                    "not_verified",
                    evidence={"attempt_id": _A1, "marker_object": sealed_a1},
                ),
                _readback(4, READBACK_APPLIED, _M1, object_format="sha256"),
                _resumed(),
            ],
            6,
        ),
    ]
    for name, rows, expected_seq in cases:
        verdict = run_cli(name, rows)
        assert verdict["verdict"] == "UNKNOWN_INQUIRE"
        assert verdict["evidence_seq"] == expected_seq
        assert verdict["evidence"] == f"opposing markers or claims for {_OP} contradict"
        assert run_mirror(rows) == FAILED


@pytest.mark.parametrize(
    ("state", "external_effect"),
    [
        ("confirmed_done", None),
        ("unknown", "confirmed_done"),
    ],
)
@pytest.mark.parametrize("seal_via", ["seal_record", "stop_readback"])
def test_executor_confirmed_done_after_seal_or_sealed_readback_contradicts(
    state: str, external_effect: str | None, seal_via: str
) -> None:
    """An executor claiming confirmed_done after a seal or sealed read-back contradicts."""
    claim_row = _outcome(state=state, external_effect=external_effect)
    absent = _verified("absent", "not_verified", evidence={})

    if seal_via == "seal_record":
        facts = _rows(_claim(), _declared(), _opened(_A1), _seal(_A1), claim_row, absent)
        expected_seq = 5
    else:
        rb = _readback(4, READBACK_SEALED, _M1, object_format="sha256")
        facts = _rows(
            _claim(), _declared(), _opened(_A1), _stopped(_A1), rb, claim_row, absent, _resumed()
        )
        expected_seq = 6

    expected = (
        "UNKNOWN_INQUIRE",
        expected_seq,
        f"opposing markers or claims for {_OP} contradict",
    )
    assert decide(facts, _PEER) == expected
    assert effect_unknown(facts) is True
    assert _retry(facts, _PEER) == expected


def test_executor_confirmed_done_before_seal_vs_before_sealed_readback() -> None:
    """Terminal confirmed_done blocks a seal, while open claim or sealed read-back contradicts."""
    absent = _verified("absent", "not_verified", evidence={})

    # 1. Terminal confirmed_done ends A1 first, so a later operation_sealed does not apply.
    terminal_then_seal = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _outcome(state="confirmed_done"),
        _seal(_A1),
        absent,
    )
    assert terminal_then_seal.operations[_OP].contradicted_seq is None
    verdict_terminal_seal = decide(terminal_then_seal, _PEER)
    assert verdict_terminal_seal is not None
    assert verdict_terminal_seal[0] == "SAFE_TO_RETRY"

    # 2. Non-terminal external_effect=confirmed_done keeps A1 open; a later seal contradicts.
    open_claim_then_seal = _rows(
        _claim(),
        _declared(),
        _opened(_A1),
        _outcome(state="unknown", external_effect="confirmed_done"),
        _seal(_A1),
        absent,
    )
    expected_seal = (
        "UNKNOWN_INQUIRE",
        5,
        f"opposing markers or claims for {_OP} contradict",
    )
    assert decide(open_claim_then_seal, _PEER) == expected_seal
    assert effect_unknown(open_claim_then_seal) is True

    # 3. confirmed_done (state or external_effect) followed by a sealed read-back contradicts.
    rb = _readback(4, READBACK_SEALED, _M1, object_format="sha256")
    for state, ext in (("confirmed_done", None), ("unknown", "confirmed_done")):
        facts = _rows(
            _claim(),
            _declared(),
            _opened(_A1),
            _stopped(_A1),
            _outcome(state=state, external_effect=ext),
            rb,
            absent,
            _resumed(),
        )
        expected_rb = (
            "UNKNOWN_INQUIRE",
            6,
            f"opposing markers or claims for {_OP} contradict",
        )
        assert decide(facts, _PEER) == expected_rb
        assert effect_unknown(facts) is True
        assert _retry(facts, _PEER) == expected_rb


@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
@pytest.mark.parametrize(
    ("state", "external_effect"),
    [
        ("not_started", None),
        ("unknown", "not_started"),
    ],
)
def test_executor_not_started_and_applied_readback_contradict_in_both_orders(
    object_format: str, state: str, external_effect: str | None
) -> None:
    """An executor claiming not_started with an applied read-back contradicts in both orders."""
    claim_row = _outcome(state=state, external_effect=external_effect)
    rb = _readback(4, READBACK_APPLIED, _M1, object_format=object_format)
    verified = _verified("observed", "verified", evidence={})

    rb_first = _rows(
        _claim(), _declared(), _opened(_A1), _stopped(_A1), rb, claim_row, verified, _resumed()
    )
    claim_first = _rows(
        _claim(), _declared(), _opened(_A1), _stopped(_A1), claim_row, rb, verified, _resumed()
    )

    expected = (
        "UNKNOWN_INQUIRE",
        6,
        f"opposing markers or claims for {_OP} contradict",
    )
    for facts in (rb_first, claim_first):
        assert decide(facts, _PEER) == expected
        assert effect_unknown(facts) is True
        assert _retry(facts, _PEER) == expected


def test_executor_claim_scoping_ignores_non_executor_and_earlier_attempts() -> None:
    """Only the sender's latest attempt receives outcome claims; other senders are ignored."""
    absent = _verified("absent", "not_verified", evidence={})

    # Non-executor reporting confirmed_done on sealed A1 contradicts nothing.
    other_sender_sealed = _rows(
        _claim(),
        _declared(),
        _opened(_A1, executor="P/worker"),
        _seal(_A1),
        _outcome(executor="P/other", state="confirmed_done"),
        absent,
    )
    assert other_sender_sealed.operations[_OP].contradicted_seq is None
    verdict_other = decide(other_sender_sealed, _PEER)
    assert verdict_other is not None
    assert verdict_other[0] == "SAFE_TO_RETRY"

    # Same executor opens A1 (sealed), then A2 (open) and reports confirmed_done -> A2 only.
    latest_attempt_only = _rows(
        _claim(),
        _declared(),
        _opened(_A1, executor="P/worker"),
        _seal(_A1),
        _opened(_A2, executor="P/worker"),
        _outcome(executor="P/worker", state="confirmed_done"),
        absent,
    )
    assert latest_attempt_only.operations[_OP].contradicted_seq is None
    verdict_latest = decide(latest_attempt_only, _PEER)
    assert verdict_latest is not None
    assert verdict_latest[0] == "SAFE_TO_RETRY"


def test_incident_timeline_cli_and_ops_mirror_surface_executor_claim_contradictions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI incident timeline and ops mirror fail closed on executor claims opposing markers."""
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

    probe_seal_then_done = [
        _claim(),
        _declared(),
        _opened(_A1),
        _seal(_A1),
        _outcome(state="confirmed_done"),
        _verified("absent", "not_verified", evidence={}),
    ]
    probe_verdict = run_cli("seal_then_done", probe_seal_then_done)
    assert probe_verdict["verdict"] == "UNKNOWN_INQUIRE"
    assert probe_verdict["evidence_seq"] == 5
    assert probe_verdict["evidence"] == f"opposing markers or claims for {_OP} contradict"
    assert run_mirror(probe_seal_then_done) == FAILED

    probe_not_started_then_applied = [
        _claim(),
        _declared(),
        _opened(_A1),
        _stopped(_A1),
        _outcome(state="not_started"),
        _readback(4, READBACK_APPLIED, _M1, object_format="sha256"),
        _verified("observed", "verified", evidence={}),
        _resumed(),
    ]
    applied_verdict = run_cli("not_started_then_applied", probe_not_started_then_applied)
    assert applied_verdict["verdict"] == "UNKNOWN_INQUIRE"
    assert applied_verdict["evidence_seq"] == 6
    assert applied_verdict["evidence"] == f"opposing markers or claims for {_OP} contradict"
    assert run_mirror(probe_not_started_then_applied) == FAILED
