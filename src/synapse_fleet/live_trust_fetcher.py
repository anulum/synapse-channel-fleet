# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — generation-aware trust and TLS fetcher
"""Rebuild the peer fetcher before a changed trust generation is used."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from typing import Any, cast

from synapse_channel.core.clock_skew import ClockSkew
from synapse_channel.core.multihub_follower import EventFetcher
from synapse_channel.core.multihub_transport import network_fetcher
from synapse_channel.core.persistence import StoredEvent
from synapse_channel.core.protocol import ProtocolNegotiation

from synapse_fleet.federation_trust import FederationTrust, TrustSnapshot
from synapse_fleet.pinned_transport import pinned_connector_from_pem
from synapse_fleet.sync_daemon import PeerLink


class LiveTrustFetcher:
    """A cached network fetcher rebuilt from the latest valid trust snapshot.

    Parameters
    ----------
    link : PeerLink
        Peer URI, id, and batch limit.
    local_id : str
        Identity presented to the peer hub.
    token : str | None
        Optional bearer token forwarded to the peer.
    trust : FederationTrust
        Live loader retaining the config and store paths.
    authorisation_clock : Callable[[], float]
        UNIX epoch clock sampled by the authoriser.

    Notes
    -----
    A failed reload raises before ``_fetcher`` is called. The previous fetcher
    remains cached only so a later valid generation may be compared and rebuilt;
    it is never used as a fallback for the failed poll.
    """

    def __init__(
        self,
        *,
        link: PeerLink,
        local_id: str,
        token: str | None,
        trust: FederationTrust,
        authorisation_clock: Callable[[], float] = time.time,
    ) -> None:
        """Retain wiring without loading trust material or opening a socket.

        Parameters
        ----------
        link : PeerLink
            Peer URI, id, and page limit.
        local_id : str
            Identity presented to the peer hub.
        token : str | None
            Optional bearer token forwarded to the peer.
        trust : FederationTrust
            Live loader retaining the authoritative config and store paths.
        authorisation_clock : Callable[[], float]
            UNIX epoch clock sampled by the snapshot authoriser.
        """
        self._link = link
        self._local_id = local_id
        self._token = token
        self._trust = trust
        self._authorisation_clock = authorisation_clock
        self._generation: str | None = None
        self._fetcher: EventFetcher | None = None
        self.last_clock_skew: ClockSkew | None = None
        self.last_protocol_negotiation: ProtocolNegotiation | None = None
        self.last_log_end_seq: int | None = None

    @property
    def generation(self) -> str | None:
        """Return the generation backing the current inner fetcher.

        Returns
        -------
        str | None
            SHA-256 generation digest, or None before the first valid poll.
        """
        return self._generation

    def _build_fetcher(self, snapshot: TrustSnapshot) -> EventFetcher:
        """Build policy and TLS transport from one immutable generation."""
        connector = pinned_connector_from_pem(
            snapshot.certificate_pem,
            source=", ".join(snapshot.peer.certfiles),
        )
        return network_fetcher(
            self._link.uri,
            local_id=self._local_id,
            token=self._token,
            limit=self._link.batch_limit,
            authoriser=snapshot.authoriser(self._authorisation_clock),
            connector=cast("Any", connector),
        )

    def _current_fetcher(self) -> EventFetcher:
        """Return a fetcher for the latest valid generation or raise."""
        snapshot = self._trust.snapshot_for(self._link.peer_id)
        if self._fetcher is None or self._generation != snapshot.generation:
            fetcher = self._build_fetcher(snapshot)
            self._fetcher = fetcher
            self._generation = snapshot.generation
        return self._fetcher

    def _copy_observations(self, fetcher: EventFetcher) -> None:
        """Expose current core transport observations to ``SyncDaemon``."""
        skew = getattr(fetcher, "last_clock_skew", None)
        negotiation = getattr(fetcher, "last_protocol_negotiation", None)
        log_end_seq = getattr(fetcher, "last_log_end_seq", None)
        self.last_clock_skew = skew if isinstance(skew, ClockSkew) else None
        self.last_protocol_negotiation = (
            negotiation if isinstance(negotiation, ProtocolNegotiation) else None
        )
        self.last_log_end_seq = log_end_seq if isinstance(log_end_seq, int) else None

    async def __call__(self, after_seq: int) -> Sequence[StoredEvent]:
        """Fetch events using only the latest valid trust generation.

        Parameters
        ----------
        after_seq : int
            Durable peer cursor; only later events are requested.

        Returns
        -------
        Sequence[StoredEvent]
            Validated events returned by the core network fetcher.

        Raises
        ------
        FleetTrustError
            If a live trust input is inaccessible, invalid, or has no accepted
            material. The cached fetcher is not used for that poll.
        PinnedTransportError
            If captured certificate material cannot build a TLS context.
        MultiHubFetchError
            If authorisation, connection, or protocol validation fails.
        """
        fetcher = self._current_fetcher()
        try:
            return await fetcher(after_seq)
        finally:
            self._copy_observations(fetcher)
