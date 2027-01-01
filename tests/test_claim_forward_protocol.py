# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict claim-forward protocol tests
"""Prove canonical fingerprints and detached owner-verdict validation."""

import pytest
from synapse_channel.core.multihub_claim_wire import ClaimForwardRequest, ClaimForwardResult

from synapse_fleet.claim_forward_protocol import (
    MAX_FORWARD_JSON_BYTES,
    MAX_FORWARD_JSON_DEPTH,
    MAX_FORWARD_JSON_MEMBERS,
    ClaimForwardProtocolError,
    fingerprint_request,
    validate_owner_result,
)


def _request(task="t1", claimant="alice", claim=None):
    return ClaimForwardRequest(
        namespace="PROJ",
        claimant=claimant,
        task_id=task,
        claim=claim or {"task_id": task, "note": "x", "nested": {"b": 2, "a": 1}},
    )


def _result(request=None, *, expiry=1100.0, grant=None):
    request = request or _request()
    return ClaimForwardResult(
        granted=True,
        task_id=request.task_id,
        namespace=request.namespace,
        owner_hub_id="owner",
        grant=grant
        or {
            "task_id": request.task_id,
            "owner": request.claimant,
            "lease_expires_at": expiry,
        },
    )


def test_fingerprint_is_order_independent_but_covers_the_complete_body():
    mutable = {"task_id": "t1", "nested": {"a": 1, "b": 2}, "note": "x"}
    first = fingerprint_request(_request(claim=mutable))
    reordered = fingerprint_request(
        _request(claim={"note": "x", "nested": {"b": 2, "a": 1}, "task_id": "t1"})
    )
    changed = fingerprint_request(_request(claim={**mutable, "note": "changed"}))
    mutable["nested"]["a"] = 99

    assert first.digest == reordered.digest
    assert first.digest != changed.digest
    assert first.request.claim["nested"] == {"a": 1, "b": 2}
    assert first.identity == ("PROJ", "t1", "alice")


@pytest.mark.parametrize(
    "claim_request",
    [
        ClaimForwardRequest(namespace="", claimant="alice", task_id="t1", claim={}),
        _request(claim={"value": float("nan")}),
        _request(claim={"value": object()}),
        _request(claim={1: "non-string-key"}),
        _request(claim={"tuple": (1, 2)}),
    ],
)
def test_non_json_or_invalid_requests_fail_closed(claim_request):
    with pytest.raises(ClaimForwardProtocolError):
        fingerprint_request(claim_request)


def test_shared_and_circular_containers_are_handled_without_recursion():
    shared_mapping = {"value": 1}
    shared_list = [shared_mapping]
    fingerprint = fingerprint_request(
        _request(
            claim={"a": shared_mapping, "b": shared_mapping, "c": shared_list, "d": shared_list}
        )
    )
    assert fingerprint.request.claim["a"] == fingerprint.request.claim["b"]

    circular: list[object] = []
    circular.append(circular)
    with pytest.raises(ClaimForwardProtocolError, match="finite JSON"):
        fingerprint_request(_request(claim={"cycle": circular}))

    mapping_cycle: dict[str, object] = {}
    mapping_cycle["self"] = mapping_cycle
    with pytest.raises(ClaimForwardProtocolError, match="finite JSON"):
        fingerprint_request(_request(claim={"cycle": mapping_cycle}))


def test_request_json_depth_and_member_bounds_are_explicit():
    value: object = 0
    for _ in range(MAX_FORWARD_JSON_DEPTH + 1):
        value = {"nested": value}
    with pytest.raises(ClaimForwardProtocolError, match="JSON depth bound"):
        fingerprint_request(_request(claim={"value": value}))

    with pytest.raises(ClaimForwardProtocolError, match="JSON bound"):
        fingerprint_request(_request(claim={"items": [0] * (MAX_FORWARD_JSON_MEMBERS + 1)}))
    with pytest.raises(ClaimForwardProtocolError, match="JSON bound"):
        fingerprint_request(
            _request(
                claim={f"field-{index}": index for index in range(MAX_FORWARD_JSON_MEMBERS + 1)}
            )
        )


def test_canonical_encoder_failure_is_normalized(monkeypatch):
    def fail_encoder(*_args, **_kwargs):
        raise RecursionError("synthetic encoder depth failure")

    monkeypatch.setattr("synapse_fleet.claim_forward_protocol.json.dumps", fail_encoder)
    with pytest.raises(ClaimForwardProtocolError, match="finite JSON"):
        fingerprint_request(_request())


def test_request_and_owner_verdict_canonical_bytes_are_bounded():
    oversized = "x" * (MAX_FORWARD_JSON_BYTES + 1)
    request = _request(claim={"blob": oversized})
    with pytest.raises(ClaimForwardProtocolError, match="byte JSON bound"):
        fingerprint_request(request)

    ordinary = _request()
    verdict = ClaimForwardResult(
        granted=False,
        task_id=ordinary.task_id,
        namespace=ordinary.namespace,
        owner_hub_id="owner",
        detail=oversized,
        grant=None,
    )
    with pytest.raises(ClaimForwardProtocolError, match="byte JSON bound"):
        validate_owner_result(ordinary, verdict, now=1000.0, expected_owner_hub_id="owner")


def test_owner_verdict_json_depth_and_member_bounds_are_explicit():
    request = _request()
    value: object = 0
    for _ in range(MAX_FORWARD_JSON_DEPTH + 1):
        value = [value]
    deep = _result(request, grant={"nested": value})
    with pytest.raises(ClaimForwardProtocolError, match="JSON depth bound"):
        validate_owner_result(request, deep, now=1000.0, expected_owner_hub_id="owner")

    wide = _result(
        request,
        grant={"items": [0] * (MAX_FORWARD_JSON_MEMBERS + 1)},
    )
    with pytest.raises(ClaimForwardProtocolError, match="JSON bound"):
        validate_owner_result(request, wide, now=1000.0, expected_owner_hub_id="owner")


def test_validated_grant_and_denial_shapes_are_detached():
    request = _request()
    nested = ["original"]
    grant = _result(
        request,
        grant={
            "task_id": "t1",
            "owner": "alice",
            "lease_expires_at": 1100.0,
            "nested": nested,
        },
    )
    denial = ClaimForwardResult(
        granted=False,
        task_id="t1",
        namespace="PROJ",
        owner_hub_id="owner",
        grant=None,
    )

    snapshot, expiry = validate_owner_result(
        request,
        grant,
        now=1000.0,
        expected_owner_hub_id="owner",
    )
    denied_snapshot, denied_expiry = validate_owner_result(
        request,
        denial,
        now=1000.0,
        expected_owner_hub_id=None,
    )
    nested.append("mutated")

    assert expiry == 1100.0
    assert snapshot.grant is not None
    assert snapshot.grant["nested"] == ["original"]
    assert denied_snapshot == denial
    assert denied_expiry is None


@pytest.mark.parametrize(
    ("result", "now", "match"),
    [
        (
            ClaimForwardResult(
                granted=1,
                task_id="t1",
                namespace="PROJ",
                owner_hub_id="owner",
                grant=None,
            ),
            1000.0,
            "boolean",
        ),
        (
            ClaimForwardResult(
                granted=False,
                task_id="t1",
                namespace="PROJ",
                owner_hub_id=" ",
                grant=None,
            ),
            1000.0,
            "identifier",
        ),
        (_result(expiry=True), 1000.0, "expiry"),
        (_result(expiry=10**400), 1000.0, "expiry"),
        (_result(expiry=float("inf")), 1000.0, "finite JSON"),
        (_result(grant={"task_id": "t1", "owner": "alice", 1: "bad"}), 1000.0, "keys"),
        (
            ClaimForwardResult(
                granted=True,
                task_id="t1",
                namespace="PROJ",
                owner_hub_id="owner",
                detail=1,
                grant={"task_id": "t1", "owner": "alice", "lease_expires_at": 1100.0},
            ),
            1000.0,
            "detail",
        ),
        (
            ClaimForwardResult(
                granted=True,
                task_id="t1",
                namespace="PROJ",
                owner_hub_id="owner",
                grant=[],
            ),
            1000.0,
            "grant",
        ),
        (_result(), float("nan"), "clock"),
        (_result(), 10**400, "clock"),
        (_result(), True, "clock"),
    ],
)
def test_invalid_verdict_primitives_fail_closed(result, now, match):
    with pytest.raises(ClaimForwardProtocolError, match=match):
        validate_owner_result(
            _request(),
            result,
            now=now,
            expected_owner_hub_id=None,
        )


def test_a_lease_end_is_compared_as_it_was_written() -> None:
    """One second beyond ``now`` is in the future, also where a float would round it away."""
    _snapshot, expiry = validate_owner_result(
        _request(), _result(expiry=2**53 + 1), now=float(2**53), expected_owner_hub_id="owner"
    )
    assert expiry == 2**53
