# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the resilient forwarded-claim client
"""Retry, idempotency, and metrics over the core forward seam (faked)."""

import pytest
from synapse_channel.core.multihub_claim_transport import (
    ClaimForwardError,
    ClaimForwardRequest,
    ClaimForwardResult,
)

from synapse_fleet.claim_forwarding import (
    ClaimForwardExhausted,
    ResilientClaimForwarder,
    RetryPolicy,
)


def _request(task_id="t1", claimant="alice", namespace="PROJ"):
    return ClaimForwardRequest(
        namespace=namespace, claimant=claimant, task_id=task_id, claim={"note": "x"}
    )


def _granted(task_id="t1", namespace="PROJ"):
    return ClaimForwardResult(
        granted=True,
        task_id=task_id,
        namespace=namespace,
        owner_hub_id="hub-owner",
        detail="granted",
        grant={"owner": "alice", "lease": 60},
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


def _forwarder(script, **policy):
    forward = _Forward(script)
    fwd = ResilientClaimForwarder(
        forward=forward,
        policy=RetryPolicy(**policy) if policy else RetryPolicy(),
        sleeper=_sleeper_noop,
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
    assert first is second
    assert len(forward.calls) == 1, "same (namespace, task, claimant) must not re-forward"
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
    )
    await fwd.forward_claim(_request())
    assert delays == [1.0, 2.0]


def test_backoff_sequence_is_capped():
    policy = RetryPolicy(attempts=5, initial_backoff=1.0, factor=3.0, max_backoff=9.0)
    assert [policy.backoff(n) for n in range(1, 5)] == [1.0, 3.0, 9.0, 9.0]
    with pytest.raises(ValueError, match="retry_index"):
        policy.backoff(0)


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"attempts": 0}, "attempts"),
        ({"initial_backoff": 0.0}, "initial_backoff"),
        ({"factor": 0.5}, "factor"),
        ({"initial_backoff": 5.0, "max_backoff": 1.0}, "max_backoff"),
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
