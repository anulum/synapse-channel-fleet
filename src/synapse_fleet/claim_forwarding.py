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
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from functools import partial

from synapse_channel.federation_api.claims import (
    ClaimForwardError,
    ClaimForwardRequest,
    ClaimForwardResult,
)
from synapse_channel.federation_api.models import (
    HubEvent,
)

from synapse_fleet.claim_forward_cache import (
    LeaseGrantCache,
    extract_grant_invalidations,
)
from synapse_fleet.claim_forward_protocol import (
    ClaimForwardProtocolError,
    FingerprintedRequest,
    fingerprint_request,
    validate_owner_result,
)

ForwardFn = Callable[[ClaimForwardRequest], Awaitable[ClaimForwardResult]]
AsyncSleeper = Callable[[float], Awaitable[None]]


class ClaimForwardExhausted(RuntimeError):
    """Every forward attempt failed on transport; the claim was not granted.

    Parameters
    ----------
    attempts : int
        How many forward attempts ran.
    last_error : str
        The final transport reason.
    """

    def __init__(self, attempts: int, last_error: str) -> None:
        self.attempts = attempts
        self.last_error = last_error
        super().__init__(
            f"claim forward failed after {attempts} attempt(s); last error: {last_error}"
        )


@dataclass(frozen=True)
class RetryPolicy:
    """Bounded retry with exponential backoff for transport failures.

    Attributes
    ----------
    attempts : int, default=3
        Total attempts including the first (>= 1).
    initial_backoff : float, default=0.5
        Delay before the second attempt, in seconds (> 0).
    factor : float, default=2.0
        Multiplier applied per further retry (>= 1).
    max_backoff : float, default=10.0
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

        Examples
        --------
        Four attempts allow three retries, at 0.5, 1 and 2 seconds; a fourth delay
        would meet the bound:

        >>> policy = RetryPolicy(attempts=4, initial_backoff=0.5, factor=2.0, max_backoff=3.0)
        >>> [policy.backoff(index) for index in range(1, policy.attempts)]
        [0.5, 1.0, 2.0]
        >>> policy.backoff(4)
        3.0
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
    forwarded : int, default=0
        Distinct forward operations begun (cache hits excluded).
    granted : int, default=0
        Forwards the owner granted.
    denied : int, default=0
        Forwards the owner authoritatively denied.
    failed : int, default=0
        Forwards that failed on transport exhaustion, invalid protocol data,
        invalidation before delivery, or an unexpected internal exception.
        Counted once per invalidated operation, not per waiting caller.
    retries : int, default=0
        Individual retry attempts made across all forwards.
    deduplicated : int, default=0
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
class _ForwardFlight:
    fingerprint: FingerprintedRequest
    registered: asyncio.Event = field(default_factory=asyncio.Event)
    invalidated: bool = False
    failure_recorded: bool = False
    waiters: int = 0


@dataclass
class ResilientClaimForwarder:
    """Retry plus exact in-flight/lease dedupe over the Core forward.

    Attributes
    ----------
    forward : ForwardFn, default=field(repr=False)
        The bound core forward (``forward_claim`` with its uri/token
        applied); injected so the transport and tests share one seam.
    policy : RetryPolicy, default=field(default_factory=RetryPolicy)
        Retry/backoff policy for transport failures.
    sleeper : AsyncSleeper, default=field(default=asyncio.sleep, repr=False)
        Awaited between retries; injected so tests drive time.
    expected_owner_hub_id : str | None, default=None
        Configured authoritative owner used to reject mismatched results.
    cache : LeaseGrantCache, default=field(default_factory=LeaseGrantCache, repr=False)
        Bounded LRU of exact requests with verified live leases.
    metrics : ClaimForwardMetrics, default=field(default_factory=ClaimForwardMetrics)
        Counters of forwarded, retried and failed claims.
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
    _pending: dict[asyncio.Task[ClaimForwardResult], _ForwardFlight] = field(
        default_factory=dict, init=False, repr=False
    )

    def __post_init__(self) -> None:
        """Reject an empty configured owner identity."""
        if self.expected_owner_hub_id is not None and not self.expected_owner_hub_id.strip():
            raise ValueError("expected_owner_hub_id must be non-empty when supplied")

    def _discard_inflight(
        self,
        digest: bytes,
        flight: _ForwardFlight,
        completed: asyncio.Task[ClaimForwardResult],
    ) -> None:
        """Remove only the completed task still registered for this digest."""
        if self._inflight.get(digest) is completed:
            del self._inflight[digest]
        if flight.waiters == 0:
            self._pending.pop(completed, None)
        try:
            completed.exception()
        except asyncio.CancelledError:
            pass

    def _require_current(self, flight: _ForwardFlight) -> None:
        if flight.invalidated:
            if not flight.failure_recorded:
                self.metrics.failed += 1
                flight.failure_recorded = True
            raise ClaimForwardProtocolError(
                "claim forward invalidated by observed release; request a fresh owner verdict"
            )

    async def _forward_uncached(
        self,
        flight: _ForwardFlight,
    ) -> ClaimForwardResult:
        """Run one authoritative forward with bounded transport retries."""
        # Eager task factories must not run the transport before invalidation can see it.
        await flight.registered.wait()
        self.metrics.forwarded += 1
        fingerprint = flight.fingerprint
        last_error = ""
        for attempt in range(1, self.policy.attempts + 1):
            self._require_current(flight)
            try:
                result = await self.forward(fingerprint.request)
            except ClaimForwardError as exc:
                self._require_current(flight)
                last_error = str(exc)
                if attempt < self.policy.attempts:
                    self.metrics.retries += 1
                    await self.sleeper(self.policy.backoff(attempt))
                continue
            except Exception:
                self.metrics.failed += 1
                raise
            self._require_current(flight)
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
            mismatched, expired, from an unexpected hub, or invalidated before
            delivery. An invalidated operation is not automatically retried.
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
            flight = _ForwardFlight(fingerprint)
            task = asyncio.create_task(self._forward_uncached(flight))
            self._inflight[fingerprint.digest] = task
            self._pending[task] = flight
            task.add_done_callback(partial(self._discard_inflight, fingerprint.digest, flight))
            flight.registered.set()
        else:
            flight = self._pending[task]
            self.metrics.deduplicated += 1
        flight.waiters += 1
        try:
            result = await asyncio.shield(task)
            self._require_current(flight)
            return result
        finally:
            flight.waiters -= 1
            if flight.waiters == 0 and task.done():
                self._discard_inflight(fingerprint.digest, flight, task)

    def invalidate(self, namespace: str, task_id: str, claimant: str | None = None) -> int:
        """Fence matching cached and not-yet-delivered results after release.

        Parameters
        ----------
        namespace : str
            Exact namespace of the released task.
        task_id : str
            Exact id of the released task.
        claimant : str | None, default=None
            Exact claimant, or all claimants when omitted.

        Returns
        -------
        int
            Number of matching cache entries removed, excluding in-flight work.

        Notes
        -----
        Call on the forwarder's event loop. Matching old waiters receive
        ClaimForwardProtocolError, even if the transport has already completed.
        New callers cannot join the old operation. Invalidation does not cancel
        an owner request or revoke a result already delivered to the consumer.
        Tracking lasts only while a transport or its waiters remain pending.
        """
        for task, flight in self._pending.items():
            identity = flight.fingerprint.identity
            if (
                identity[0] == namespace
                and identity[1] == task_id
                and (claimant is None or identity[2] == claimant)
            ):
                flight.invalidated = True
                digest = flight.fingerprint.digest
                if self._inflight.get(digest) is task:
                    del self._inflight[digest]
        return self.cache.invalidate(namespace, task_id, claimant)

    def invalidate_owner(self, owner_hub_id: str) -> int:
        """Fence pending operations and evict cached grants for ``owner_hub_id``.

        Parameters
        ----------
        owner_hub_id : str
            Owning peer hub whose cached grants and pending forwards should be
            fenced (for example, when peer sync observes a partition or failure).

        Returns
        -------
        int
            Number of matching cache entries removed, excluding in-flight work.
        """
        if self.expected_owner_hub_id in (None, owner_hub_id):
            for task, flight in self._pending.items():
                flight.invalidated = True
                digest = flight.fingerprint.digest
                if self._inflight.get(digest) is task:
                    del self._inflight[digest]
        return self.cache.invalidate_owner(owner_hub_id)

    def observe_events(self, events: Iterable[HubEvent]) -> int:
        """Fence matching pending operations and evict cache entries for peer events.

        Parameters
        ----------
        events : Iterable[HubEvent]
            Observed peer events (releases, handoffs, or superseding claims)
            received from a journal drain or follower poll.

        Returns
        -------
        int
            Total number of matching cache entries removed, excluding in-flight work.
        """
        removed = 0
        for directive in extract_grant_invalidations(events):
            if self.expected_owner_hub_id in (None, directive.owner_hub_id):
                for task, flight in self._pending.items():
                    identity = flight.fingerprint.identity
                    if identity[1] != directive.task_id:
                        continue
                    if directive.namespace is not None and identity[0] != directive.namespace:
                        continue
                    if (
                        directive.exclude_claimant is not None
                        and identity[2] == directive.exclude_claimant
                        and directive.max_lease_expires_at is None
                    ):
                        continue
                    flight.invalidated = True
                    digest = flight.fingerprint.digest
                    if self._inflight.get(digest) is task:
                        del self._inflight[digest]
            removed += self.cache.apply_invalidation(directive)
        return removed

    @property
    def cache_size(self) -> int:
        """Return the bounded live grant count."""
        return self.cache.size

    @property
    def inflight_size(self) -> int:
        """Return joinable exact requests, excluding invalidated old transports."""
        return len(self._inflight)
