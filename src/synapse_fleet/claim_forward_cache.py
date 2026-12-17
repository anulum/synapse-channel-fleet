# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — exact request fingerprints and lease-bounded grant cache
"""Retain verified live grants under bounded exact request fingerprints."""

from __future__ import annotations

import math
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from synapse_channel.federation_api.claims import (
    ClaimForwardResult,
)
from synapse_channel.federation_api.models import (
    EventKind,
    HubEvent,
)

from synapse_fleet.claim_forward_protocol import (
    ClaimForwardProtocolError,
    FingerprintedRequest,
    validate_owner_result,
)

Clock = Callable[[], float]

DEFAULT_MAX_GRANT_TTL = 15.0
"""Default local upper bound (seconds) on cached owner grants across partitions."""


@dataclass(frozen=True)
class ObservedGrantInvalidation:
    """One cache/in-flight invalidation directive derived from a peer event.

    Attributes
    ----------
    owner_hub_id : str
        Owning peer hub that authored the event.
    task_id : str
        Task affected by the observed release, handoff, or superseding claim.
    namespace : str | None, default=None
        Explicit namespace if carried by the event payload, or ``None`` to
        match any namespace owned by ``owner_hub_id`` for ``task_id``.
    exclude_claimant : str | None, default=None
        When set (for a superseding claim or task update), preserve entries
        held by that same claimant unless ``max_lease_expires_at`` shortened
        their lease.
    max_lease_expires_at : float | None, default=None
        Optional observed lease expiry bound; entries whose cached lease
        exceeds this bound are evicted so shortened leases are not served stale.
    """

    owner_hub_id: str
    task_id: str
    namespace: str | None = None
    exclude_claimant: str | None = None
    max_lease_expires_at: float | None = None


def _non_empty_str(value: object) -> str | None:
    """Return a stripped non-empty string, or ``None``."""
    if isinstance(value, str):
        stripped = value.strip()
        if stripped:
            return stripped
    return None


def _finite_number(value: object) -> float | None:
    """Return a finite float, or ``None`` for booleans or non-finite values."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    numeric = float(value)
    return numeric if math.isfinite(numeric) else None


def extract_grant_invalidations(
    events: Iterable[HubEvent],
) -> tuple[ObservedGrantInvalidation, ...]:
    """Derive fail-safe grant invalidation targets from observed peer events.

    Parameters
    ----------
    events : Iterable[HubEvent]
        Observed peer events received from a journal or follower poll.

    Returns
    -------
    tuple[ObservedGrantInvalidation, ...]
        Invalidation directives for observed releases, handoffs, and
        superseding or lease-shortening claim events.
    """
    directives: list[ObservedGrantInvalidation] = []
    for event in events:
        task_id = _non_empty_str(event.payload.get("task_id"))
        if task_id is None:
            continue
        namespace = _non_empty_str(event.payload.get("namespace")) or _non_empty_str(
            event.payload.get("project")
        )
        if event.kind in (EventKind.RELEASE, EventKind.HANDOFF):
            directives.append(
                ObservedGrantInvalidation(
                    owner_hub_id=event.hub_id,
                    task_id=task_id,
                    namespace=namespace,
                )
            )
        elif event.kind in (EventKind.CLAIM, EventKind.TASK_UPDATE):
            owner = _non_empty_str(event.payload.get("owner"))
            lease_expires = _finite_number(event.payload.get("lease_expires_at"))
            directives.append(
                ObservedGrantInvalidation(
                    owner_hub_id=event.hub_id,
                    task_id=task_id,
                    namespace=namespace,
                    exclude_claimant=owner,
                    max_lease_expires_at=lease_expires,
                )
            )
    return tuple(directives)


@dataclass(frozen=True)
class _GrantEntry:
    """One cache value bounded by both lease and local TTL."""

    result: ClaimForwardResult
    expires_at: float
    lease_expires_at: float
    owner_hub_id: str
    identity: tuple[str, str, str]


@dataclass
class LeaseGrantCache:
    """Bounded LRU of exact requests with still-live verified leases.

    Attributes
    ----------
    max_entries : int, default=1024
        Maximum retained grants.
    max_ttl : float, default=DEFAULT_MAX_GRANT_TTL
        Local upper bound even when the remote lease is longer. Defaults to
        :data:`DEFAULT_MAX_GRANT_TTL` (15 seconds) to bound stale reuse during
        an unnotified network partition.
    clock : Clock, default=time.time
        UNIX clock used for expiry and deterministic tests.
    """

    max_entries: int = 1024
    max_ttl: float = DEFAULT_MAX_GRANT_TTL
    clock: Clock = time.time

    def __post_init__(self) -> None:
        """Validate bounds and initialise the private ordered mapping."""
        if (
            isinstance(self.max_entries, bool)
            or not isinstance(self.max_entries, int)
            or self.max_entries <= 0
        ):
            raise ValueError("max_entries must be a positive integer")
        if (
            isinstance(self.max_ttl, bool)
            or not isinstance(self.max_ttl, (int, float))
            or not math.isfinite(self.max_ttl)
            or self.max_ttl <= 0
        ):
            raise ValueError("max_ttl must be a positive finite number")
        self._entries: OrderedDict[bytes, _GrantEntry] = OrderedDict()

    def _now(self) -> float:
        """Return a finite clock reading."""
        now = self.clock()
        if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
            raise ClaimForwardProtocolError("forwarding clock must be finite")
        return float(now)

    def _purge_expired(self, now: float) -> None:
        """Remove every entry whose local/lease bound has elapsed."""
        expired = [digest for digest, entry in self._entries.items() if entry.expires_at <= now]
        for digest in expired:
            del self._entries[digest]

    def get(self, fingerprint: FingerprintedRequest) -> ClaimForwardResult | None:
        """Return one live exact grant and refresh its LRU position."""
        now = self._now()
        self._purge_expired(now)
        entry = self._entries.get(fingerprint.digest)
        if entry is None:
            return None
        self._entries.move_to_end(fingerprint.digest)
        snapshot, _lease_expires_at = validate_owner_result(
            fingerprint.request,
            entry.result,
            now=now,
            expected_owner_hub_id=None,
        )
        return snapshot

    def put(
        self,
        fingerprint: FingerprintedRequest,
        result: ClaimForwardResult,
    ) -> None:
        """Retain one verified grant until the earlier lease/local deadline."""
        now = self._now()
        snapshot, lease_expires_at = validate_owner_result(
            fingerprint.request,
            result,
            now=now,
            expected_owner_hub_id=None,
        )
        if lease_expires_at is None:
            raise ClaimForwardProtocolError("denied owner verdict cannot enter the grant cache")
        expires_at = min(lease_expires_at, now + float(self.max_ttl))
        self._entries[fingerprint.digest] = _GrantEntry(
            result=snapshot,
            expires_at=expires_at,
            lease_expires_at=lease_expires_at,
            owner_hub_id=snapshot.owner_hub_id,
            identity=fingerprint.identity,
        )
        self._entries.move_to_end(fingerprint.digest)
        self._purge_expired(now)
        while len(self._entries) > self.max_entries:
            self._entries.popitem(last=False)

    def invalidate(self, namespace: str, task_id: str, claimant: str | None = None) -> int:
        """Drop grants after an observed release or explicit operator action.

        Parameters
        ----------
        namespace : str
            Exact namespace of the released task.
        task_id : str
            Exact id of the released task.
        claimant : str | None, default=None
            Exact claimant whose grants are dropped; ``None`` drops every
            claimant's.

        Returns
        -------
        int
            Number of matching cache entries removed.
        """
        matches = [
            digest
            for digest, entry in self._entries.items()
            if entry.identity[0] == namespace
            and entry.identity[1] == task_id
            and (claimant is None or entry.identity[2] == claimant)
        ]
        for digest in matches:
            del self._entries[digest]
        return len(matches)

    def invalidate_owner(self, owner_hub_id: str) -> int:
        """Drop every cached grant issued by ``owner_hub_id``.

        Used when a peer link fails or partitions so cached leases from an
        unobserved owner are not reused blindly while remote releases cannot
        be drained.

        Parameters
        ----------
        owner_hub_id : str
            Owning peer hub whose cached grants should be evicted.

        Returns
        -------
        int
            Number of matching cache entries removed.
        """
        matches = [
            digest for digest, entry in self._entries.items() if entry.owner_hub_id == owner_hub_id
        ]
        for digest in matches:
            del self._entries[digest]
        return len(matches)

    def apply_invalidation(self, directive: ObservedGrantInvalidation) -> int:
        """Apply one observed-event invalidation directive to cached entries.

        Parameters
        ----------
        directive : ObservedGrantInvalidation
            Invalidation target extracted from a peer journal event.

        Returns
        -------
        int
            Number of cache entries removed.
        """
        matches: list[bytes] = []
        for digest, entry in self._entries.items():
            if entry.owner_hub_id != directive.owner_hub_id:
                continue
            if entry.identity[1] != directive.task_id:
                continue
            if directive.namespace is not None and entry.identity[0] != directive.namespace:
                continue
            if directive.exclude_claimant is not None and (
                entry.identity[2] == directive.exclude_claimant
                and (
                    directive.max_lease_expires_at is None
                    or entry.lease_expires_at <= directive.max_lease_expires_at
                )
            ):
                continue
            matches.append(digest)
        for digest in matches:
            del self._entries[digest]
        return len(matches)

    def invalidate_for_events(self, events: Iterable[HubEvent]) -> int:
        """Evict cached grants invalidated by observed peer journal events.

        Parameters
        ----------
        events : Iterable[HubEvent]
            Observed peer events from a follower poll or journal drain.

        Returns
        -------
        int
            Total number of cache entries removed.
        """
        removed = 0
        for directive in extract_grant_invalidations(events):
            removed += self.apply_invalidation(directive)
        return removed

    @property
    def size(self) -> int:
        """Return the number of currently live entries."""
        now = self._now()
        self._purge_expired(now)
        return len(self._entries)
