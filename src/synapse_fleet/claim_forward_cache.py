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
from collections.abc import Callable
from dataclasses import dataclass

from synapse_channel.core.multihub_claim_wire import ClaimForwardResult

from synapse_fleet.claim_forward_protocol import (
    ClaimForwardProtocolError,
    FingerprintedRequest,
    validate_owner_result,
)

Clock = Callable[[], float]


@dataclass(frozen=True)
class _GrantEntry:
    """One cache value bounded by both lease and local TTL."""

    result: ClaimForwardResult
    expires_at: float
    identity: tuple[str, str, str]


@dataclass
class LeaseGrantCache:
    """Bounded LRU of exact requests with still-live verified leases.

    Parameters
    ----------
    max_entries : int
        Maximum retained grants.
    max_ttl : float
        Local upper bound even when the remote lease is longer.
    clock : Clock
        UNIX clock used for expiry and deterministic tests.
    """

    max_entries: int = 1024
    max_ttl: float = 300.0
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
            identity=fingerprint.identity,
        )
        self._entries.move_to_end(fingerprint.digest)
        self._purge_expired(now)
        while len(self._entries) > self.max_entries:
            self._entries.popitem(last=False)

    def invalidate(self, namespace: str, task_id: str, claimant: str | None = None) -> int:
        """Drop grants after an observed release or explicit operator action.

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

    @property
    def size(self) -> int:
        """Return the number of currently live entries."""
        now = self._now()
        self._purge_expired(now)
        return len(self._entries)
