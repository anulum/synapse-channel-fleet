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

from synapse_channel.federation_api.identity import (
    PeerRegistrationSigner,
)
from synapse_channel.federation_api.models import (
    JournalInstance,
    StoredEvent,
)
from synapse_channel.federation_api.peers import (
    ClockSkew,
    EventFetcher,
    network_fetcher,
)
from synapse_channel.federation_api.protocol import (
    ProtocolNegotiation,
)

from synapse_fleet.federation_trust import FederationTrust, TrustSnapshot
from synapse_fleet.pinned_transport import pinned_connector_from_pem
from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.token_source import (
    TokenMaterial,
    TokenSource,
    no_token_material,
    redacted_peer_error,
)


class LiveTrustFetcher:
    """A cached network fetcher rebuilt from the latest valid trust snapshot.

    Parameters
    ----------
    link : PeerLink
        Peer URI, id, and batch limit.
    local_id : str
        Identity presented to the peer hub.
    token_source : TokenSource | None
        Optional just-in-time bearer source re-read before every poll.
    trust : FederationTrust
        Live loader retaining the config and store paths.
    authorisation_clock : Callable[[], float]
        UNIX epoch clock sampled by the authoriser.
    signer : PeerRegistrationSigner | None
        Identity key signing each pull frame, for a hub that requires identity
        binding but cannot see a client certificate; ``None`` sends it unsigned.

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
        token_source: TokenSource | None,
        trust: FederationTrust,
        authorisation_clock: Callable[[], float] = time.time,
        signer: PeerRegistrationSigner | None = None,
    ) -> None:
        """Retain wiring without loading trust material or opening a socket.

        Parameters
        ----------
        link : PeerLink
            Peer URI, id, and page limit.
        local_id : str
            Identity presented to the peer hub.
        token_source : TokenSource | None
            Optional just-in-time bearer source re-read before every poll.
        trust : FederationTrust
            Live loader retaining the authoritative config and store paths.
        authorisation_clock : Callable[[], float], default=time.time
            UNIX epoch clock sampled by the snapshot authoriser.
        signer : PeerRegistrationSigner | None, default=None
            Identity key signing each pull frame, or ``None``.
        """
        self._link = link
        self._local_id = local_id
        self._token_source = token_source
        self._trust = trust
        self._authorisation_clock = authorisation_clock
        self._signer = signer
        self._generation: str | None = None
        self._token_fingerprint: bytes | None = None
        self._fetcher: EventFetcher | None = None
        self.last_clock_skew: ClockSkew | None = None
        self.last_protocol_negotiation: ProtocolNegotiation | None = None
        self.last_log_end_seq: int | None = None
        self.last_journal_instance: JournalInstance | None = None

    @property
    def generation(self) -> str | None:
        """Return the generation backing the current inner fetcher.

        Returns
        -------
        str | None
            SHA-256 generation digest, or None before the first valid poll.
        """
        return self._generation

    def _token_material(self) -> TokenMaterial:
        """Read the current token or return stable open-peer material."""
        if self._token_source is None:
            return no_token_material()
        return self._token_source.read()

    def _build_fetcher(self, snapshot: TrustSnapshot, token: str | None) -> EventFetcher:
        """Build policy and TLS transport from one immutable generation."""
        connector = pinned_connector_from_pem(
            snapshot.certificate_pem,
            source=", ".join(snapshot.peer.certfiles),
            client_certificate_pem=snapshot.client_certificate_pem,
            client_key_pem=snapshot.client_key_pem,
        )
        return network_fetcher(
            self._link.uri,
            local_id=self._local_id,
            token=token,
            limit=self._link.batch_limit,
            authoriser=snapshot.authoriser(self._authorisation_clock),
            connector=cast("Any", connector),
            signer=self._signer,
        )

    def _current_fetcher(self, material: TokenMaterial) -> EventFetcher:
        """Return a fetcher for the latest trust and token generations."""
        snapshot = self._trust.snapshot_for(self._link.peer_id)
        if (
            self._fetcher is None
            or self._generation != snapshot.generation
            or self._token_fingerprint != material.fingerprint
        ):
            fetcher = self._build_fetcher(snapshot, material.value)
            self._fetcher = fetcher
            self._generation = snapshot.generation
            self._token_fingerprint = material.fingerprint
        return self._fetcher

    def _copy_observations(self, fetcher: EventFetcher) -> None:
        """Expose current core transport observations to ``SyncDaemon``."""
        skew = getattr(fetcher, "last_clock_skew", None)
        negotiation = getattr(fetcher, "last_protocol_negotiation", None)
        log_end_seq = getattr(fetcher, "last_log_end_seq", None)
        instance = getattr(fetcher, "last_journal_instance", None)
        self.last_clock_skew = skew if isinstance(skew, ClockSkew) else None
        self.last_protocol_negotiation = (
            negotiation if isinstance(negotiation, ProtocolNegotiation) else None
        )
        self.last_log_end_seq = (
            log_end_seq
            if isinstance(log_end_seq, int) and not isinstance(log_end_seq, bool)
            else None
        )
        self.last_journal_instance = instance if isinstance(instance, JournalInstance) else None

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
        RedactedPeerError
            If a token was in scope; the original chain is replaced so no
            reflected credential can reach status or logs.
        """
        material = self._token_material()
        fetcher: EventFetcher | None = None
        safe_failure: Exception | None = None
        try:
            fetcher = self._current_fetcher(material)
            return await fetcher(after_seq)
        except Exception as exc:
            safe = redacted_peer_error(exc, material.value)
            if safe is exc:
                raise
            safe_failure = safe
        finally:
            if fetcher is not None:
                self._copy_observations(fetcher)
        raise safe_failure
