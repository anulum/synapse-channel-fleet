# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — resilient forwarded-claim client
"""Retry, idempotency, and metrics around the core claim-forward seam.

The open-source core forwards one claim to its owning hub and fails
closed on any transport error. Production forwarding needs more: a
transport blip should be retried with backoff, a re-sent request for a
claim already granted this run must not forward a second time (the grant
is idempotent on the owner, but a duplicate round-trip is waste and a
double operator log), a timeout must surface an operator-visible reason,
and the fleet console needs forwarded/granted/denied/failed counts.

A DENIAL is authoritative and is never retried — only transport failures
(``ClaimForwardError``) are. The idempotency key is
``(namespace, task_id, claimant)``: the same tuple returns the cached
grant without a second network call; a different claimant is a distinct
forward.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from synapse_channel.core.multihub_claim_transport import ClaimForwardError
from synapse_channel.core.multihub_claim_wire import ClaimForwardRequest, ClaimForwardResult

ForwardFn = Callable[[ClaimForwardRequest], Awaitable[ClaimForwardResult]]
AsyncSleeper = Callable[[float], Awaitable[None]]


class ClaimForwardExhausted(RuntimeError):
    """Every forward attempt failed on transport; the claim was not granted."""

    def __init__(self, attempts: int, last_error: str) -> None:
        """Record how many attempts ran and the final transport reason."""
        self.attempts = attempts
        self.last_error = last_error
        super().__init__(
            f"claim forward failed after {attempts} attempt(s); last error: {last_error}"
        )


@dataclass(frozen=True)
class RetryPolicy:
    """Bounded retry with exponential backoff for transport failures.

    Parameters
    ----------
    attempts : int
        Total attempts including the first (>= 1).
    initial_backoff : float
        Delay before the second attempt, in seconds (> 0).
    factor : float
        Multiplier applied per further retry (>= 1).
    max_backoff : float
        Upper bound on the delay (>= initial_backoff).
    """

    attempts: int = 3
    initial_backoff: float = 0.5
    factor: float = 2.0
    max_backoff: float = 10.0

    def __post_init__(self) -> None:
        """Validate the policy.

        Raises
        ------
        ValueError
            If any field is out of range.
        """
        if self.attempts < 1:
            raise ValueError("attempts must be >= 1")
        if self.initial_backoff <= 0:
            raise ValueError("initial_backoff must be positive")
        if self.factor < 1:
            raise ValueError("factor must be >= 1")
        if self.max_backoff < self.initial_backoff:
            raise ValueError("max_backoff must be >= initial_backoff")

    def backoff(self, retry_index: int) -> float:
        """Return the delay before retry ``retry_index`` (1-based).

        Parameters
        ----------
        retry_index : int
            Which retry is about to be scheduled (1 = first retry).

        Returns
        -------
        float
            Seconds to wait.

        Raises
        ------
        ValueError
            If ``retry_index`` < 1.
        """
        if retry_index < 1:
            raise ValueError("retry_index must be >= 1")
        return min(self.initial_backoff * self.factor ** (retry_index - 1), self.max_backoff)


@dataclass
class ClaimForwardMetrics:
    """Cumulative counters for the fleet console.

    Attributes
    ----------
    forwarded : int
        Distinct forward operations begun (cache hits excluded).
    granted : int
        Forwards the owner granted.
    denied : int
        Forwards the owner authoritatively denied.
    failed : int
        Forwards that exhausted retries on transport failure.
    retries : int
        Individual retry attempts made across all forwards.
    deduplicated : int
        Requests served from the idempotency cache without a network call.
    """

    forwarded: int = 0
    granted: int = 0
    denied: int = 0
    failed: int = 0
    retries: int = 0
    deduplicated: int = 0

    def to_dict(self) -> dict[str, int]:
        """Return the counters as a plain mapping."""
        return {
            "forwarded": self.forwarded,
            "granted": self.granted,
            "denied": self.denied,
            "failed": self.failed,
            "retries": self.retries,
            "deduplicated": self.deduplicated,
        }


def _key(request: ClaimForwardRequest) -> tuple[str, str, str]:
    """Return the idempotency key of a request."""
    return (request.namespace, request.task_id, request.claimant)


@dataclass
class ResilientClaimForwarder:
    """Retry + idempotency + metrics wrapper over the core forward.

    Parameters
    ----------
    forward : ForwardFn
        The bound core forward (``forward_claim`` with its uri/token
        applied); injected so the transport and tests share one seam.
    policy : RetryPolicy
        Retry/backoff policy for transport failures.
    sleeper : AsyncSleeper
        Awaited between retries; injected so tests drive time.
    """

    forward: ForwardFn
    policy: RetryPolicy = field(default_factory=RetryPolicy)
    sleeper: AsyncSleeper = asyncio.sleep
    metrics: ClaimForwardMetrics = field(default_factory=ClaimForwardMetrics)
    _granted: dict[tuple[str, str, str], ClaimForwardResult] = field(default_factory=dict)

    async def forward_claim(self, request: ClaimForwardRequest) -> ClaimForwardResult:
        """Forward one claim, retrying transport failures, deduping grants.

        Parameters
        ----------
        request : ClaimForwardRequest
            The claim to grant on the owning hub.

        Returns
        -------
        ClaimForwardResult
            The owner's verdict (granted or denied). A denial is returned,
            never raised.

        Raises
        ------
        ClaimForwardExhausted
            If every attempt failed on transport (fail-closed — the claim
            was not granted).
        """
        key = _key(request)
        cached = self._granted.get(key)
        if cached is not None:
            self.metrics.deduplicated += 1
            return cached

        self.metrics.forwarded += 1
        last_error = ""
        for attempt in range(1, self.policy.attempts + 1):
            try:
                result = await self.forward(request)
            except ClaimForwardError as exc:
                last_error = str(exc)
                if attempt < self.policy.attempts:
                    self.metrics.retries += 1
                    await self.sleeper(self.policy.backoff(attempt))
                continue
            if result.granted:
                self.metrics.granted += 1
                self._granted[key] = result
            else:
                self.metrics.denied += 1
            return result

        self.metrics.failed += 1
        raise ClaimForwardExhausted(self.policy.attempts, last_error)
