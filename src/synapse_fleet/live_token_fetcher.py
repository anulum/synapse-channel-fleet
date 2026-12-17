# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — credential-refreshing peer fetcher
"""Rebuild a peer transport when its just-in-time token changes."""

from __future__ import annotations

from collections.abc import Callable, Sequence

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
)
from synapse_channel.federation_api.protocol import (
    ProtocolNegotiation,
)

from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.token_source import (
    TokenMaterial,
    TokenSource,
    no_token_material,
    redacted_peer_error,
)

FetcherBuilder = Callable[..., EventFetcher]


class LiveTokenFetcher:
    """Cache a transport only for the current token-file generation.

    Construction retains the peer wiring and eagerly builds the initial transport.

    Parameters
    ----------
    link : PeerLink
        Peer address and page limit.
    local_id : str
        Identity presented to the peer.
    token_source : TokenSource | None
        Just-in-time credential source. ``None`` means an open peer.
    fetcher_builder : FetcherBuilder
        Core transport constructor, injected for focused tests.
    signer : PeerRegistrationSigner | None, default=None
        Identity key signing each pull frame, for a hub that requires identity
        binding but cannot see a client certificate; ``None`` sends it unsigned.

    Raises
    ------
    TokenSourceError
        If a file-backed token is missing, unreadable, or unsafe.
    RedactedPeerError
        If building the initial transport fails while a token is in scope; the
        original exception chain is replaced before it can reach logs.
    """

    def __init__(
        self,
        *,
        link: PeerLink,
        local_id: str,
        token_source: TokenSource | None,
        fetcher_builder: FetcherBuilder,
        signer: PeerRegistrationSigner | None = None,
    ) -> None:
        self._link = link
        self._local_id = local_id
        self._token_source = token_source
        self._fetcher_builder = fetcher_builder
        self._signer = signer
        self._fingerprint: bytes | None = None
        self._fetcher: EventFetcher | None = None
        self.last_clock_skew: ClockSkew | None = None
        self.last_protocol_negotiation: ProtocolNegotiation | None = None
        self.last_log_end_seq: int | None = None
        self.last_journal_instance: JournalInstance | None = None
        material = self._token_material()
        safe_failure: Exception | None = None
        try:
            self._current_fetcher(material)
        except Exception as exc:
            safe = redacted_peer_error(exc, material.value)
            if safe is exc:
                raise
            safe_failure = safe
        if safe_failure is not None:
            raise safe_failure

    def _token_material(self) -> TokenMaterial:
        """Read the current token or return stable open-peer material."""
        if self._token_source is None:
            return no_token_material()
        return self._token_source.read()

    def _current_fetcher(self, material: TokenMaterial) -> EventFetcher:
        """Return a transport built for the current credential generation."""
        if self._fetcher is None or self._fingerprint != material.fingerprint:
            self._fetcher = self._fetcher_builder(
                self._link.uri,
                local_id=self._local_id,
                token=material.value,
                limit=self._link.batch_limit,
                signer=self._signer,
            )
            self._fingerprint = material.fingerprint
        return self._fetcher

    def _copy_observations(self, fetcher: EventFetcher) -> None:
        """Expose transport observations without carrying credential data."""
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
        """Fetch with the current token and redact any reflected credential.

        Parameters
        ----------
        after_seq : int
            Durable peer cursor.

        Returns
        -------
        Sequence[StoredEvent]
            Events returned by the core transport.

        Raises
        ------
        TokenSourceError
            If a file-backed token is missing, unreadable, or unsafe.
        RedactedPeerError
            If a token was in scope; the original exception chain is replaced
            before the failure can reach daemon status or logs.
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
