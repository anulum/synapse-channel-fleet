# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the resilient forwarded-claim client
"""Exercise retry, exact deduplication, cancellation, and fail-closed metrics."""

import asyncio

import pytest
from synapse_channel.core.multihub_claim_transport import (
    ClaimForwardError,
    ClaimForwardRequest,
    ClaimForwardResult,
)

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.claim_forward_cache import LeaseGrantCache
from synapse_fleet.claim_forward_protocol import ClaimForwardProtocolError
from synapse_fleet.claim_forwarding import (
    ClaimForwardExhausted,
    ResilientClaimForwarder,
    RetryPolicy,
)


def _request(task_id="t1", claimant="alice", namespace="PROJ", note="x"):
    return ClaimForwardRequest(
        namespace=namespace,
        claimant=claimant,
        task_id=task_id,
        claim={"task_id": task_id, "note": note},
    )


def _granted(task_id="t1", namespace="PROJ", claimant="alice", expiry=1100.0):
    return ClaimForwardResult(
        granted=True,
        task_id=task_id,
        namespace=namespace,
        owner_hub_id="hub-owner",
        detail="granted",
        grant={
            "task_id": task_id,
            "owner": claimant,
            "lease_expires_at": expiry,
            "status": "claimed",
        },
    )


def _denied(task_id="t1", namespace="PROJ"):
    return ClaimForwardResult(
        granted=False,
        task_id=task_id,
        namespace=namespace,
        owner_hub_id="hub-owner",
        detail="already held",
        grant=None,
    )


class _Forward:
    """Scripted forward: yields queued outcomes/errors, records calls."""

    def __init__(self, script):
        self._script = list(script)
        self.calls = []

    async def __call__(self, request):
        self.calls.append(request)
        outcome = self._script.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


async def _sleeper_noop(_delay):
    return None


def _forwarder(script, *, clock=None, expected_owner="hub-owner", **policy):
    forward = _Forward(script)
    fwd = ResilientClaimForwarder(
        forward=forward,
        policy=RetryPolicy(**policy) if policy else RetryPolicy(),
        sleeper=_sleeper_noop,
        expected_owner_hub_id=expected_owner,
        cache=LeaseGrantCache(clock=clock or (lambda: 1000.0)),
    )
    return fwd, forward


async def test_first_attempt_grant_counts_and_returns():
    fwd, forward = _forwarder([_granted()])
    result = await fwd.forward_claim(_request())
    assert result.granted is True
    assert len(forward.calls) == 1
    assert fwd.metrics.to_dict() == {
        "forwarded": 1,
        "granted": 1,
        "denied": 0,
        "failed": 0,
        "retries": 0,
        "deduplicated": 0,
    }


async def test_denial_is_returned_not_raised_and_not_retried():
    fwd, forward = _forwarder([_denied()])
    result = await fwd.forward_claim(_request())
    assert result.granted is False
    assert len(forward.calls) == 1
    assert fwd.metrics.denied == 1
    assert fwd.metrics.retries == 0


async def test_transport_failure_is_retried_then_succeeds():
    fwd, forward = _forwarder(
        [ClaimForwardError("dropped"), ClaimForwardError("dropped"), _granted()],
        attempts=3,
    )
    result = await fwd.forward_claim(_request())
    assert result.granted is True
    assert len(forward.calls) == 3
    assert fwd.metrics.retries == 2
    assert fwd.metrics.granted == 1


async def test_exhausted_retries_fail_closed():
    fwd, forward = _forwarder([ClaimForwardError("boom")] * 3, attempts=3)
    with pytest.raises(ClaimForwardExhausted) as excinfo:
        await fwd.forward_claim(_request())
    assert excinfo.value.attempts == 3
    assert "boom" in excinfo.value.last_error
    assert len(forward.calls) == 3
    assert fwd.metrics.failed == 1
    assert fwd.metrics.granted == 0


async def test_idempotent_regrant_skips_the_network():
    fwd, forward = _forwarder([_granted()])
    first = await fwd.forward_claim(_request())
    second = await fwd.forward_claim(_request())
    assert first == second
    assert first is not second
    assert len(forward.calls) == 1, "the same exact request must not re-forward"
    assert fwd.metrics.deduplicated == 1
    assert fwd.metrics.forwarded == 1


async def test_different_claimant_is_a_distinct_forward():
    fwd, forward = _forwarder([_granted(), _denied()])
    await fwd.forward_claim(_request(claimant="alice"))
    await fwd.forward_claim(_request(claimant="bob"))
    assert len(forward.calls) == 2
    assert fwd.metrics.deduplicated == 0


async def test_denial_is_not_cached():
    fwd, forward = _forwarder([_denied(), _granted()])
    first = await fwd.forward_claim(_request())
    assert first.granted is False
    second = await fwd.forward_claim(_request())
    assert second.granted is True
    assert len(forward.calls) == 2, "a denial must be re-attempted, not cached"


async def test_backoff_delays_are_scheduled_between_retries():
    delays = []

    async def recording_sleeper(delay):
        delays.append(delay)

    forward = _Forward([ClaimForwardError("x"), ClaimForwardError("x"), _granted()])
    fwd = ResilientClaimForwarder(
        forward=forward,
        policy=RetryPolicy(attempts=3, initial_backoff=1.0, factor=2.0, max_backoff=10.0),
        sleeper=recording_sleeper,
        cache=LeaseGrantCache(clock=lambda: 1000.0),
    )
    await fwd.forward_claim(_request())
    assert delays == [1.0, 2.0]


def test_backoff_sequence_is_capped():
    policy = RetryPolicy(attempts=5, initial_backoff=1.0, factor=3.0, max_backoff=9.0)
    assert [policy.backoff(n) for n in range(1, 5)] == [1.0, 3.0, 9.0, 9.0]
    with pytest.raises(ValueError, match="retry_index"):
        policy.backoff(0)
    with pytest.raises(ValueError, match="retry_index"):
        policy.backoff(True)
    assert policy.backoff(10_000) == 9.0


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"attempts": 0}, "attempts"),
        ({"attempts": True}, "attempts"),
        ({"initial_backoff": 0.0}, "initial_backoff"),
        ({"initial_backoff": float("nan")}, "initial_backoff"),
        ({"initial_backoff": 10**400}, "initial_backoff"),
        ({"initial_backoff": True}, "initial_backoff"),
        ({"factor": 0.5}, "factor"),
        ({"factor": float("inf")}, "factor"),
        ({"factor": 10**400}, "factor"),
        ({"factor": True}, "factor"),
        ({"initial_backoff": 5.0, "max_backoff": 1.0}, "max_backoff"),
        ({"max_backoff": float("inf")}, "max_backoff"),
        ({"max_backoff": 10**400}, "max_backoff"),
        ({"max_backoff": True}, "max_backoff"),
    ],
)
def test_invalid_policies_are_rejected(kwargs, match):
    with pytest.raises(ValueError, match=match):
        RetryPolicy(**kwargs)


async def test_single_attempt_policy_does_not_retry():
    fwd, forward = _forwarder([ClaimForwardError("once")], attempts=1)
    with pytest.raises(ClaimForwardExhausted):
        await fwd.forward_claim(_request())
    assert len(forward.calls) == 1
    assert fwd.metrics.retries == 0


async def test_changed_claim_body_is_not_deduplicated():
    fwd, forward = _forwarder([_granted(), _granted()])

    await fwd.forward_claim(_request(note="first"))
    await fwd.forward_claim(_request(note="changed"))

    assert len(forward.calls) == 2
    assert fwd.metrics.deduplicated == 0


async def test_cache_expires_at_remote_lease_and_reforwards():
    clock = [1000.0]
    fwd, forward = _forwarder(
        [_granted(expiry=1010.0), _granted(expiry=1030.0)],
        clock=lambda: clock[0],
    )

    first = await fwd.forward_claim(_request())
    cached = await fwd.forward_claim(_request())
    assert cached == first
    assert cached is not first
    clock[0] = 1011.0
    second = await fwd.forward_claim(_request())

    assert second is not first
    assert len(forward.calls) == 2
    assert fwd.metrics.deduplicated == 1


async def test_observed_release_invalidation_forces_successful_reclaim():
    fwd, forward = _forwarder([_granted(expiry=1100.0), _granted(expiry=1150.0)])

    await fwd.forward_claim(_request())
    assert fwd.invalidate("PROJ", "t1", "alice") == 1
    reclaimed = await fwd.forward_claim(_request())

    assert reclaimed.granted is True
    assert len(forward.calls) == 2
    assert fwd.invalidate("PROJ", "missing") == 0


@pytest.mark.parametrize("claimant", ["alice", None])
async def test_invalidation_refuses_old_waiters_without_joining_new_request(
    claimant: str | None,
) -> None:
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def forward(request: ClaimForwardRequest) -> ClaimForwardResult:
        nonlocal calls
        calls += 1
        if calls == 1:
            entered.set()
            await release.wait()
            return _granted(expiry=1100.0)
        return _granted(expiry=1200.0)

    fwd = ResilientClaimForwarder(forward=forward, cache=LeaseGrantCache(clock=lambda: 1000.0))
    old = asyncio.create_task(fwd.forward_claim(_request()))
    joined = asyncio.create_task(fwd.forward_claim(_request()))
    try:
        await asyncio.wait_for(entered.wait(), HANG_GUARD_SECONDS)
        assert fwd.invalidate("PROJ", "t1", claimant) == 0
        assert fwd.invalidate("PROJ", "t1", claimant) == 0
        fresh = await asyncio.wait_for(fwd.forward_claim(_request()), HANG_GUARD_SECONDS)
        assert fresh.grant["lease_expires_at"] == 1200.0
        release.set()
        for waiter in (old, joined):
            with pytest.raises(ClaimForwardProtocolError, match="invalidated"):
                await asyncio.wait_for(waiter, 1)
        assert (await fwd.forward_claim(_request())) == fresh
        assert calls == 2
    finally:
        release.set()
        await asyncio.gather(old, joined, return_exceptions=True)


async def test_concurrent_exact_requests_share_one_inflight_transport():
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def forward(_request):
        nonlocal calls
        calls += 1
        entered.set()
        await release.wait()
        return _granted()

    fwd = ResilientClaimForwarder(
        forward=forward,
        expected_owner_hub_id="hub-owner",
        cache=LeaseGrantCache(clock=lambda: 1000.0),
    )
    first = asyncio.create_task(fwd.forward_claim(_request()))
    await asyncio.wait_for(entered.wait(), timeout=HANG_GUARD_SECONDS)
    second = asyncio.create_task(fwd.forward_claim(_request()))
    await asyncio.sleep(0)
    assert fwd.inflight_size == 1
    release.set()
    first_result, second_result = await asyncio.gather(first, second)
    await asyncio.sleep(0)

    assert first_result is second_result
    assert calls == 1
    assert fwd.metrics.deduplicated == 1
    assert fwd.inflight_size == 0


async def test_cancelling_one_waiter_does_not_cancel_shared_forward():
    entered = asyncio.Event()
    release = asyncio.Event()

    async def forward(_request):
        entered.set()
        await release.wait()
        return _granted()

    fwd = ResilientClaimForwarder(
        forward=forward,
        expected_owner_hub_id="hub-owner",
        cache=LeaseGrantCache(clock=lambda: 1000.0),
    )
    cancelled = asyncio.create_task(fwd.forward_claim(_request()))
    await asyncio.wait_for(entered.wait(), timeout=HANG_GUARD_SECONDS)
    survivor = asyncio.create_task(fwd.forward_claim(_request()))
    cancelled.cancel()
    with pytest.raises(asyncio.CancelledError):
        await cancelled
    release.set()

    assert (await survivor).granted is True


async def test_cancelled_inflight_callback_is_removed_without_leaking_cancellation() -> None:
    async def cancelled_forward(request: ClaimForwardRequest) -> ClaimForwardResult:
        raise asyncio.CancelledError

    fwd = ResilientClaimForwarder(forward=cancelled_forward)
    with pytest.raises(asyncio.CancelledError):
        await fwd.forward_claim(_request())
    await asyncio.sleep(0)
    assert fwd.inflight_size == 0
    assert not fwd._pending


async def test_stale_completion_callback_does_not_remove_replacement_task() -> None:
    entered = [asyncio.Event(), asyncio.Event()]
    release = [asyncio.Event(), asyncio.Event()]
    calls = 0

    async def forward(request: ClaimForwardRequest) -> ClaimForwardResult:
        nonlocal calls
        index = calls
        calls += 1
        entered[index].set()
        await release[index].wait()
        return _granted()

    fwd = ResilientClaimForwarder(forward=forward, cache=LeaseGrantCache(clock=lambda: 1000.0))
    old = asyncio.create_task(fwd.forward_claim(_request()))
    tasks = [old]
    try:
        await asyncio.wait_for(entered[0].wait(), HANG_GUARD_SECONDS)
        fwd.invalidate("PROJ", "t1")
        fresh = asyncio.create_task(fwd.forward_claim(_request()))
        tasks.append(fresh)
        await asyncio.wait_for(entered[1].wait(), HANG_GUARD_SECONDS)
        release[0].set()
        with pytest.raises(ClaimForwardProtocolError, match="invalidated"):
            await old
        joined = asyncio.create_task(fwd.forward_claim(_request()))
        tasks.append(joined)
        await asyncio.sleep(0)
        assert fwd.inflight_size == 1
        assert calls == 2
        release[1].set()
        assert (await fresh).granted
        assert (await joined).granted
    finally:
        for event in release:
            event.set()
        await asyncio.gather(*tasks, return_exceptions=True)
    assert not fwd._pending


@pytest.mark.parametrize(
    "result",
    [
        _granted(task_id="wrong"),
        _granted(namespace="WRONG"),
        ClaimForwardResult(
            granted=True,
            task_id="t1",
            namespace="PROJ",
            owner_hub_id="wrong-owner",
            grant={"task_id": "t1", "owner": "alice", "lease_expires_at": 1100.0},
        ),
        _granted(claimant="bob"),
        _granted(expiry=float("nan")),
        _granted(expiry=999.0),
        ClaimForwardResult(
            granted=True,
            task_id="t1",
            namespace="PROJ",
            owner_hub_id="hub-owner",
            grant=None,
        ),
        ClaimForwardResult(
            granted=False,
            task_id="t1",
            namespace="PROJ",
            owner_hub_id="hub-owner",
            grant={"task_id": "t1"},
        ),
    ],
)
async def test_malformed_or_mismatched_owner_result_fails_closed(result):
    fwd, _forward = _forwarder([result])

    with pytest.raises(ClaimForwardProtocolError):
        await fwd.forward_claim(_request())

    assert fwd.metrics.failed == 1
    assert fwd.metrics.granted == 0
    assert fwd.cache_size == 0


async def test_invalid_request_and_unexpected_failure_count_as_failed():
    fwd, _forward = _forwarder([])
    with pytest.raises(ClaimForwardProtocolError):
        await fwd.forward_claim(_request(note=float("nan")))
    assert fwd.metrics.failed == 1

    async def broken(_request):
        raise RuntimeError("bug")

    broken_forwarder = ResilientClaimForwarder(
        forward=broken,
        cache=LeaseGrantCache(clock=lambda: 1000.0),
    )
    with pytest.raises(RuntimeError, match="bug"):
        await broken_forwarder.forward_claim(_request())
    assert broken_forwarder.metrics.failed == 1


def test_empty_expected_owner_is_rejected():
    with pytest.raises(ValueError, match="expected_owner_hub_id"):
        ResilientClaimForwarder(forward=_Forward([]), expected_owner_hub_id="")


async def test_release_between_completed_transport_and_waiter_delivery() -> None:
    removed: list[int] = []

    def invalidate() -> None:
        removed.append(fwd.invalidate("PROJ", "t1"))

    async def forward(request: ClaimForwardRequest) -> ClaimForwardResult:
        asyncio.get_running_loop().call_soon(invalidate)
        return _granted()

    fwd = ResilientClaimForwarder(forward=forward, cache=LeaseGrantCache(clock=lambda: 1000.0))
    waiters = [asyncio.create_task(fwd.forward_claim(_request())) for _ in range(2)]
    results = await asyncio.gather(*waiters, return_exceptions=True)
    assert all(isinstance(result, ClaimForwardProtocolError) for result in results)
    assert removed == [1]
    assert fwd.cache_size == 0
    assert fwd.metrics.failed == 1
    assert not fwd._pending


@pytest.mark.parametrize("boundary", ["transport", "backoff", "denial"])
async def test_invalidation_stops_old_retries_and_verdicts(boundary: str) -> None:
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def forward(request: ClaimForwardRequest) -> ClaimForwardResult:
        nonlocal calls
        calls += 1
        if calls > 1:
            return _granted()
        if boundary != "backoff":
            entered.set()
            await release.wait()
        if boundary == "denial":
            return _denied()
        raise ClaimForwardError("interrupted")

    async def sleeper(delay: float) -> None:
        entered.set()
        await release.wait()

    fwd = ResilientClaimForwarder(
        forward=forward, sleeper=sleeper, cache=LeaseGrantCache(clock=lambda: 1000.0)
    )
    old = asyncio.create_task(fwd.forward_claim(_request()))
    try:
        await asyncio.wait_for(entered.wait(), HANG_GUARD_SECONDS)
        fwd.invalidate("PROJ", "t1")
        release.set()
        with pytest.raises(ClaimForwardProtocolError, match="invalidated"):
            await asyncio.wait_for(old, 1)
        assert calls == 1
        assert fwd.metrics.failed == 1
        assert (await fwd.forward_claim(_request())).granted
    finally:
        release.set()
        await asyncio.gather(old, return_exceptions=True)


@pytest.mark.parametrize(
    "identity", [("OTHER", "t1", None), ("PROJ", "other", None), ("PROJ", "t1", "bob")]
)
async def test_unrelated_invalidation_preserves_pending_request(
    identity: tuple[str, str, str | None],
) -> None:
    async def forward(request: ClaimForwardRequest) -> ClaimForwardResult:
        assert fwd.invalidate(*identity) == 0
        return _granted()

    fwd = ResilientClaimForwarder(forward=forward, cache=LeaseGrantCache(clock=lambda: 1000.0))
    assert (await fwd.forward_claim(_request())).granted
    assert fwd.cache_size == 1
    assert fwd.metrics.failed == 0


async def test_cancelled_only_waiter_does_not_forget_pending_invalidation() -> None:
    entered = asyncio.Event()
    release = asyncio.Event()
    finished = asyncio.Event()

    async def forward(request: ClaimForwardRequest) -> ClaimForwardResult:
        entered.set()
        await release.wait()
        finished.set()
        return _granted()

    fwd = ResilientClaimForwarder(forward=forward, cache=LeaseGrantCache(clock=lambda: 1000.0))
    waiter = asyncio.create_task(fwd.forward_claim(_request()))
    try:
        await asyncio.wait_for(entered.wait(), HANG_GUARD_SECONDS)
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter
        assert fwd.invalidate("PROJ", "t1") == 0
        release.set()
        await asyncio.wait_for(finished.wait(), HANG_GUARD_SECONDS)
        await asyncio.sleep(0)
        assert fwd.cache_size == 0
        assert fwd.metrics.failed == 1
        assert not fwd._pending
    finally:
        release.set()
        await asyncio.gather(waiter, return_exceptions=True)


@pytest.mark.parametrize("claimant", ["alice", None])
async def test_invalidation_matches_all_bodies_and_selected_claimants(
    claimant: str | None,
) -> None:
    release = asyncio.Event()
    entered = asyncio.Event()
    calls = 0
    requests = [
        _request(note="first"),
        _request(note="other"),
        _request(claimant="bob"),
        _request(task_id="unrelated"),
        _request(namespace="OTHER"),
    ]

    async def forward(request: ClaimForwardRequest) -> ClaimForwardResult:
        nonlocal calls
        calls += 1
        if calls == len(requests):
            entered.set()
        await release.wait()
        return _granted(
            task_id=request.task_id, namespace=request.namespace, claimant=request.claimant
        )

    fwd = ResilientClaimForwarder(forward=forward, cache=LeaseGrantCache(clock=lambda: 1000.0))
    tasks = [asyncio.create_task(fwd.forward_claim(request)) for request in requests]
    try:
        await asyncio.wait_for(entered.wait(), HANG_GUARD_SECONDS)
        fwd.invalidate("PROJ", "t1", claimant)
        release.set()
        outcomes = await asyncio.wait_for(
            asyncio.gather(*tasks, return_exceptions=True), HANG_GUARD_SECONDS
        )
        refused = 3 if claimant is None else 2
        assert all(isinstance(outcome, ClaimForwardProtocolError) for outcome in outcomes[:refused])
        assert all(isinstance(outcome, ClaimForwardResult) for outcome in outcomes[refused:])
        assert fwd.cache_size == len(requests) - refused
        assert fwd.metrics.failed == refused
        assert not fwd._pending
    finally:
        release.set()
        await asyncio.gather(*tasks, return_exceptions=True)
