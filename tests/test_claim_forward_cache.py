# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — lease-aware claim cache tests
"""Prove canonical fingerprints, strict grants, LRU bounds, and expiry."""

import pytest
from synapse_channel.core.multihub_claim_wire import ClaimForwardRequest, ClaimForwardResult

from synapse_fleet.claim_forward_cache import LeaseGrantCache
from synapse_fleet.claim_forward_protocol import ClaimForwardProtocolError, fingerprint_request


def _request(task="t1", claimant="alice", claim=None):
    return ClaimForwardRequest(
        namespace="PROJ",
        claimant=claimant,
        task_id=task,
        claim=claim or {"task_id": task, "note": "x", "nested": {"b": 2, "a": 1}},
    )


def _result(request=None, *, expiry=1100.0):
    request = request or _request()
    return ClaimForwardResult(
        granted=True,
        task_id=request.task_id,
        namespace=request.namespace,
        owner_hub_id="owner",
        grant={
            "task_id": request.task_id,
            "owner": request.claimant,
            "lease_expires_at": expiry,
        },
    )


def test_lru_is_bounded_refreshes_hits_and_honours_local_ttl():
    clock = [1000.0]
    cache = LeaseGrantCache(max_entries=2, max_ttl=5.0, clock=lambda: clock[0])
    first = fingerprint_request(_request(task="t1"))
    second = fingerprint_request(_request(task="t2"))
    third = fingerprint_request(_request(task="t3"))
    cache.put(first, _result(first.request, expiry=1200.0))
    cache.put(second, _result(second.request, expiry=1200.0))
    assert cache.get(first) is not None
    cache.put(third, _result(third.request, expiry=1200.0))

    assert cache.size == 2
    assert cache.get(second) is None
    assert cache.get(first) is not None
    clock[0] = 1006.0
    assert cache.size == 0


def test_invalidate_can_target_one_claimant_or_all_changed_bodies():
    cache = LeaseGrantCache(clock=lambda: 1000.0)
    alice_a = fingerprint_request(_request(claimant="alice", claim={"task_id": "t1", "n": 1}))
    alice_b = fingerprint_request(_request(claimant="alice", claim={"task_id": "t1", "n": 2}))
    bob = fingerprint_request(_request(claimant="bob"))
    for fingerprint in (alice_a, alice_b, bob):
        cache.put(fingerprint, _result(fingerprint.request))

    assert cache.invalidate("PROJ", "t1", "alice") == 2
    assert cache.size == 1
    assert cache.invalidate("PROJ", "t1") == 1
    assert cache.size == 0


def test_cached_grant_cannot_be_poisoned_through_caller_mutation():
    cache = LeaseGrantCache(clock=lambda: 1000.0)
    fingerprint = fingerprint_request(_request())
    nested = ["original"]
    result = _result(fingerprint.request)
    result.grant["nested"] = nested
    cache.put(fingerprint, result)
    nested.append("source-mutated")

    first = cache.get(fingerprint)
    assert first is not None and first.grant is not None
    first.grant["nested"].append("caller-mutated")
    second = cache.get(fingerprint)

    assert second is not None and second.grant is not None
    assert second.grant["nested"] == ["original"]


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"max_entries": 0}, "max_entries"),
        ({"max_entries": True}, "max_entries"),
        ({"max_ttl": 0.0}, "max_ttl"),
        ({"max_ttl": float("nan")}, "max_ttl"),
        ({"max_ttl": 10**400}, "max_ttl"),
        ({"max_ttl": True}, "max_ttl"),
    ],
)
def test_invalid_cache_bounds_are_rejected(kwargs, match):
    with pytest.raises(ValueError, match=match):
        LeaseGrantCache(**kwargs)


def test_cache_rejects_bad_clock_and_expiry():
    fingerprint = fingerprint_request(_request())
    for value in (float("nan"), 10**400, True, "now"):
        bad_clock = LeaseGrantCache(clock=lambda value=value: value)
        with pytest.raises(ClaimForwardProtocolError, match="clock"):
            bad_clock.get(fingerprint)

    cache = LeaseGrantCache(clock=lambda: 1000.0)
    with pytest.raises(ClaimForwardProtocolError):
        cache.put(fingerprint, _result(expiry=float("nan")))
    with pytest.raises(ClaimForwardProtocolError, match="future"):
        cache.put(fingerprint, _result(expiry=999.0))

    denial = ClaimForwardResult(
        granted=False,
        task_id="t1",
        namespace="PROJ",
        owner_hub_id="owner",
        grant=None,
    )
    with pytest.raises(ClaimForwardProtocolError, match="denied"):
        cache.put(fingerprint, denial)
