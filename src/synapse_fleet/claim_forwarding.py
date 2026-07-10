# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — resilient forwarded-claim client
"""Lease-correct retry, exact deduplication, and metrics over Core forwarding.

Transport failures alone are retried. Exact canonical requests share one
in-flight task and may reuse a strictly correlated grant only while its verified
lease and the local bounded TTL remain live. Denials and malformed verdicts are
never cached. Consumers call :meth:`ResilientClaimForwarder.invalidate` when an
observed release arrives, so a released task is re-authorised by its owner.
"""

from __future__ import annotations

import asyncio
import math
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from functools import partial

from synapse_channel.core.multihub_claim_transport import ClaimForwardError
from synapse_channel.core.multihub_claim_wire import ClaimForwardRequest, ClaimForwardResult

from synapse_fleet.claim_forward_cache import LeaseGrantCache
from synapse_fleet.claim_forward_protocol import (
    ClaimForwardProtocolError,
    FingerprintedRequest,
    fingerprint_request,
    validate_owner_result,
)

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
        if isinstance(self.attempts, bool) or not isinstance(self.attempts, int):
            raise ValueError("attempts must be a positive integer")
        if self.attempts < 1:
            raise ValueError("attempts must be >= 1")
        if (
            isinstance(self.initial_backoff, bool)
            or not isinstance(self.initial_backoff, (int, float))
            or not math.isfinite(self.initial_backoff)
            or self.initial_backoff <= 0
        ):
            raise ValueError("initial_backoff must be positive and finite")
        if (
            isinstance(self.factor, bool)
            or not isinstance(self.factor, (int, float))
            or not math.isfinite(self.factor)
            or self.factor < 1
        ):
            raise ValueError("factor must be finite and >= 1")
        if (
            isinstance(self.max_backoff, bool)
            or not isinstance(self.max_backoff, (int, float))
            or not math.isfinite(self.max_backoff)
            or self.max_backoff < self.initial_backoff
        ):
            raise ValueError("max_backoff must be finite and >= initial_backoff")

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
        if isinstance(retry_index, bool) or not isinstance(retry_index, int) or retry_index < 1:
            raise ValueError("retry_index must be >= 1")
        try:
            candidate = self.initial_backoff * self.factor ** (retry_index - 1)
        except OverflowError:
            return self.max_backoff
        return min(candidate, self.max_backoff)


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
        Forwards that failed on transport exhaustion, invalid protocol data,
        or an unexpected internal exception.
    retries : int
        Individual retry attempts made across all forwards.
    deduplicated : int
        Requests served from the live cache or joined to an in-flight request.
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


@dataclass
class ResilientClaimForwarder:
    """Retry plus exact in-flight/lease dedupe over the Core forward.

    Parameters
    ----------
    forward : ForwardFn
        The bound core forward (``forward_claim`` with its uri/token
        applied); injected so the transport and tests share one seam.
    policy : RetryPolicy
        Retry/backoff policy for transport failures.
    sleeper : AsyncSleeper
        Awaited between retries; injected so tests drive time.
    expected_owner_hub_id : str | None
        Configured authoritative owner used to reject mismatched results.
    cache : LeaseGrantCache
        Bounded LRU of exact requests with verified live leases.
    """

    forward: ForwardFn = field(repr=False)
    policy: RetryPolicy = field(default_factory=RetryPolicy)
    sleeper: AsyncSleeper = field(default=asyncio.sleep, repr=False)
    expected_owner_hub_id: str | None = None
    cache: LeaseGrantCache = field(default_factory=LeaseGrantCache, repr=False)
    metrics: ClaimForwardMetrics = field(default_factory=ClaimForwardMetrics)
    _inflight: dict[bytes, asyncio.Task[ClaimForwardResult]] = field(
        default_factory=dict,
        init=False,
        repr=False,
    )

    def __post_init__(self) -> None:
        """Reject an empty configured owner identity."""
        if self.expected_owner_hub_id is not None and not self.expected_owner_hub_id.strip():
            raise ValueError("expected_owner_hub_id must be non-empty when supplied")

    def _discard_inflight(
        self,
        digest: bytes,
        completed: asyncio.Task[ClaimForwardResult],
    ) -> None:
        """Remove only the completed task still registered for this digest."""
        if self._inflight.get(digest) is completed:
            del self._inflight[digest]
        try:
            completed.exception()
        except asyncio.CancelledError:
            pass

    async def _forward_uncached(
        self,
        fingerprint: FingerprintedRequest,
    ) -> ClaimForwardResult:
        """Run one authoritative forward with bounded transport retries."""
        self.metrics.forwarded += 1
        last_error = ""
        for attempt in range(1, self.policy.attempts + 1):
            try:
                result = await self.forward(fingerprint.request)
            except ClaimForwardError as exc:
                last_error = str(exc)
                if attempt < self.policy.attempts:
                    self.metrics.retries += 1
                    await self.sleeper(self.policy.backoff(attempt))
                continue
            except Exception:
                self.metrics.failed += 1
                raise
            try:
                result, lease_expires_at = validate_owner_result(
                    fingerprint.request,
                    result,
                    now=self.cache.clock(),
                    expected_owner_hub_id=self.expected_owner_hub_id,
                )
                if lease_expires_at is None:
                    self.metrics.denied += 1
                    return result
                self.cache.put(fingerprint, result)
            except ClaimForwardProtocolError:
                self.metrics.failed += 1
                raise
            self.metrics.granted += 1
            return result

        self.metrics.failed += 1
        raise ClaimForwardExhausted(self.policy.attempts, last_error)

    async def forward_claim(self, request: ClaimForwardRequest) -> ClaimForwardResult:
        """Forward one claim with exact in-flight and live-lease deduplication.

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
        ClaimForwardProtocolError
            If the request is not finite JSON or the owner verdict is malformed,
            mismatched, expired, or from an unexpected hub.
        """
        try:
            fingerprint = fingerprint_request(request)
            cached = self.cache.get(fingerprint)
        except ClaimForwardProtocolError:
            self.metrics.failed += 1
            raise
        if cached is not None:
            self.metrics.deduplicated += 1
            return cached
        task = self._inflight.get(fingerprint.digest)
        if task is None:
            task = asyncio.create_task(self._forward_uncached(fingerprint))
            self._inflight[fingerprint.digest] = task
            task.add_done_callback(partial(self._discard_inflight, fingerprint.digest))
        else:
            self.metrics.deduplicated += 1
        return await asyncio.shield(task)

    def invalidate(self, namespace: str, task_id: str, claimant: str | None = None) -> int:
        """Invalidate cached grants after an observed release.

        Returns
        -------
        int
            Number of matching live cache entries removed.
        """
        return self.cache.invalidate(namespace, task_id, claimant)

    @property
    def cache_size(self) -> int:
        """Return the bounded live grant count."""
        return self.cache.size

    @property
    def inflight_size(self) -> int:
        """Return the exact requests currently being forwarded."""
        return len(self._inflight)
