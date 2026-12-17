# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — per-peer transport fetcher and TLS prober selection
"""Select per-peer event fetchers, TLS probers, and configured trust loaders.

Chooses live-trust or live-token fetchers and pinned or default TLS probers
for each configured peer link, shared across ``doctor``, maintenance probing,
and ``sync run``.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from urllib.parse import urlparse

from synapse_channel.federation_api.identity import (
    PeerRegistrationSigner,
)
from synapse_channel.federation_api.peers import (
    EventFetcher,
    network_fetcher,
)

from synapse_fleet.doctor import TlsProber, default_tls_prober
from synapse_fleet.federation_trust import FederationTrust, TrustSnapshot
from synapse_fleet.fleet_config import PeerConfig
from synapse_fleet.live_token_fetcher import LiveTokenFetcher
from synapse_fleet.live_trust_fetcher import LiveTrustFetcher
from synapse_fleet.pinned_transport import pinned_tls_prober_from_pem
from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.token_source import StaticTokenSource


def default_fetcher_factory(
    local_id: str,
    *,
    trust: FederationTrust | None = None,
    trust_by_peer: Mapping[str, FederationTrust] | None = None,
    clock: Callable[[], float] = time.time,
    signer: PeerRegistrationSigner | None = None,
) -> Callable[[PeerLink], EventFetcher]:
    """Return the production fetcher factory over the core transport.

    Parameters
    ----------
    local_id : str
        Identity presented to peers.
    trust : FederationTrust | None, default=None
        When set, each link's fetcher carries the deny-by-default per-poll
        authoriser built for that peer, and a peer with a pinned
        certificate is reached only through the pinned TLS connector;
        without it the fetcher runs ungated (single-hub / trusted-LAN
        default).
    trust_by_peer : Mapping[str, FederationTrust] | None, default=None
        Preferred per-peer live trust loaders from the versioned config.
    clock : Callable[[], float], default=time.time
        Wall clock in UNIX epoch seconds passed to the authoriser and
        re-sampled per poll. Persisted peering expiries use the same clock
        domain; monotonic time is reserved for duration measurement.
    signer : PeerRegistrationSigner | None, default=None
        The configured identity key signing every link's pull frames, or
        ``None`` to send them unsigned.

    Returns
    -------
    Callable[[PeerLink], EventFetcher]
        Factory building one network fetcher per link.
    """

    def factory(link: PeerLink) -> EventFetcher:
        """Build the link's pull session with its live token, trust and signer boundaries."""
        token_source = link.token_source
        if token_source is None and link.token is not None:
            token_source = StaticTokenSource(link.token)
        peer_trust = trust_by_peer.get(link.peer_id) if trust_by_peer is not None else trust
        if peer_trust is not None:
            return LiveTrustFetcher(
                link=link,
                local_id=local_id,
                token_source=token_source,
                trust=peer_trust,
                authorisation_clock=clock,
                signer=signer,
            )
        return LiveTokenFetcher(
            link=link,
            local_id=local_id,
            token_source=token_source,
            fetcher_builder=network_fetcher,
            signer=signer,
        )

    return factory


def _authorised_tls_prober(
    peer_id: str,
    trust: FederationTrust,
    *,
    initial: TrustSnapshot,
    clock: Callable[[], float],
) -> TlsProber:
    """Build one pinned TLS prober that re-checks active federation policy before contact."""
    current_generation = initial.generation
    prober = pinned_tls_prober_from_pem(
        initial.certificate_pem,
        source=", ".join(initial.peer.certfiles),
        client_certificate_pem=initial.client_certificate_pem,
        client_key_pem=initial.client_key_pem,
    )

    async def _probe(host: str, port: int) -> float | None:
        nonlocal current_generation, prober
        live = trust.authorised_snapshot_for(peer_id, clock=clock)
        if live.generation != current_generation:
            prober = pinned_tls_prober_from_pem(
                live.certificate_pem,
                source=", ".join(live.peer.certfiles),
                client_certificate_pem=live.client_certificate_pem,
                client_key_pem=live.client_key_pem,
            )
            current_generation = live.generation
        return await prober(host, port)

    return _probe


def trust_dispatching_prober(
    links: list[PeerLink],
    trust_by_peer: Mapping[str, FederationTrust],
    *,
    clock: Callable[[], float] = time.time,
) -> TlsProber | None:
    """Build a doctor TLS prober that honours per-peer certificate pins and policy.

    Parameters
    ----------
    links : list[PeerLink]
        Diagnosed peers; each link's URI host/port keys the dispatch.
    trust_by_peer : Mapping[str, FederationTrust]
        Trust per peer id. Every link named here must have a valid live
        snapshot and is probed through the certificates and client identity
        captured in that snapshot only while federation policy allows it;
        other links use the default prober.
    clock : Callable[[], float], default=time.time
        UNIX epoch wall clock sampled before each pinned TLS probe.

    Returns
    -------
    TlsProber | None
        Dispatching prober, or None without any trust (the doctor then
        keeps its default prober).

    Raises
    ------
    FleetTrustError
        If any trusted peer is absent, revoked in trust config, inaccessible,
        or invalid.
    """
    if not trust_by_peer:
        return None
    pinned: dict[tuple[str, int], TlsProber] = {}
    for link in links:
        trust = trust_by_peer.get(link.peer_id)
        if trust is None:
            continue
        snapshot = trust.snapshot_for(link.peer_id)
        parsed = urlparse(link.uri)
        if parsed.hostname is None:
            continue
        key = (parsed.hostname, parsed.port or 443)
        pinned[key] = _authorised_tls_prober(
            link.peer_id,
            trust,
            initial=snapshot,
            clock=clock,
        )

    async def _probe(host: str, port: int) -> float | None:
        """Probe the selected snapshot pin or the default transport for this endpoint."""
        prober = pinned.get((host, port))
        if prober is None:
            return await default_tls_prober(host, port)
        return await prober(host, port)

    return _probe


def configured_trust(peer: PeerConfig) -> FederationTrust | None:
    """Load one configured peer's own trust pair with its client identity."""
    if peer.trust_config is None or peer.federation_store is None:
        return None
    return FederationTrust.load(
        federation_store=peer.federation_store,
        trust_config=peer.trust_config,
        client_certificate_file=peer.client_certificate_file,
        client_key_file=peer.client_key_file,
    )
