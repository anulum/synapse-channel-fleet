# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — build per-peer health probes from the versioned configuration
"""Build the doctor's forward-backlog probes from a versioned Fleet configuration.

Each configured ``health`` probe reuses the TLS material of its own peer: the
pinned certificate from the peer's trust pair and, when configured, the client
identity it presents to that peer. A ``wss://`` peer without a trust pair is
probed against the system trust store, as its WebSocket transport is.
"""

from __future__ import annotations

import ssl

from synapse_fleet.federation_trust import FederationTrust
from synapse_fleet.fleet_config import FleetConfig, PeerConfig
from synapse_fleet.forward_backlog import ForwardBacklogProber, forward_backlog_prober
from synapse_fleet.pinned_transport import pinned_ssl_context_from_pem
from synapse_fleet.token_source import TokenFileSource


def _peer_ssl_context(peer: PeerConfig) -> ssl.SSLContext | None:
    """Return the peer's pinned client TLS context, or ``None`` without a trust pair."""
    if peer.trust_config is None or peer.federation_store is None:
        return None
    trust = FederationTrust.load(
        federation_store=peer.federation_store,
        trust_config=peer.trust_config,
        client_certificate_file=peer.client_certificate_file,
        client_key_file=peer.client_key_file,
    )
    snapshot = trust.snapshot_for(peer.peer_id)
    return pinned_ssl_context_from_pem(
        snapshot.certificate_pem,
        source=", ".join(snapshot.peer.certfiles),
        client_certificate_pem=snapshot.client_certificate_pem,
        client_key_pem=snapshot.client_key_pem,
    )


def configured_backlog_probers(
    config: FleetConfig, peer_ids: set[str]
) -> dict[str, ForwardBacklogProber]:
    """Return a forward-backlog probe for each selected peer with a ``health`` block.

    Parameters
    ----------
    config : FleetConfig
        The validated configuration bound to this doctor run.
    peer_ids : set[str]
        Peers being diagnosed; other configured peers are not probed.

    Returns
    -------
    dict[str, ForwardBacklogProber]
        Probes keyed by peer id.

    Raises
    ------
    FleetTrustError
        If a probed peer's trust pair or client identity is unusable.
    TokenSourceError
        If a probed peer's health token file is missing or unsafe.
    PinnedTransportError
        If the pinned certificate or client identity cannot back TLS.
    """
    probers: dict[str, ForwardBacklogProber] = {}
    for peer in config.peers:
        if peer.health is None or peer.peer_id not in peer_ids:
            continue
        token_source = None
        if peer.health.token_file is not None:
            token_source = TokenFileSource(path=peer.health.token_file, peer_id=peer.peer_id)
            token_source.read()
        probers[peer.peer_id] = forward_backlog_prober(
            peer.uri,
            token_source=token_source,
            ssl_context=_peer_ssl_context(peer),
        )
    return probers
