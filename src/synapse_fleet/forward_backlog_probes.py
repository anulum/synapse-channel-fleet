# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — build per-peer health probes from the versioned configuration
"""Build the doctor's forward-backlog probes from a versioned Fleet configuration.

Each configured ``health`` probe reuses the trust the doctor probes that peer's
WebSocket through: the pinned certificate and, when configured, the client
identity it presents to that peer. A ``wss://`` peer without trust is probed
against the system trust store, as its WebSocket transport is.
"""

from __future__ import annotations

import ssl
import time
from collections.abc import Callable, Mapping

from synapse_fleet.federation_trust import FederationTrust, TrustSnapshot
from synapse_fleet.fleet_config import FleetConfig
from synapse_fleet.forward_backlog import (
    ForwardBacklog,
    ForwardBacklogProber,
    forward_backlog_prober,
)
from synapse_fleet.pinned_transport import pinned_ssl_context_from_pem
from synapse_fleet.token_source import TokenFileSource


def _pinned_ssl_context(snapshot: TrustSnapshot) -> ssl.SSLContext:
    """Build the pinned client TLS context for one validated trust snapshot."""
    return pinned_ssl_context_from_pem(
        snapshot.certificate_pem,
        source=", ".join(snapshot.peer.certfiles),
        client_certificate_pem=snapshot.client_certificate_pem,
        client_key_pem=snapshot.client_key_pem,
    )


def _authorised_backlog_prober(
    uri: str,
    *,
    peer_id: str,
    trust: FederationTrust,
    token_source: TokenFileSource | None,
    clock: Callable[[], float],
) -> ForwardBacklogProber:
    """Validate pinned trust material upfront and enforce live federation policy before probing."""
    initial = trust.snapshot_for(peer_id)
    current_generation = initial.generation
    ssl_context = _pinned_ssl_context(initial)
    prober = forward_backlog_prober(
        uri,
        token_source=token_source,
        ssl_context=ssl_context,
    )

    async def _probe() -> tuple[ForwardBacklog, ...] | None:
        nonlocal current_generation, ssl_context, prober
        live = trust.authorised_snapshot_for(peer_id, clock=clock)
        if live.generation != current_generation:
            ssl_context = _pinned_ssl_context(live)
            prober = forward_backlog_prober(
                uri,
                token_source=token_source,
                ssl_context=ssl_context,
            )
            current_generation = live.generation
        return await prober()

    return _probe


def configured_backlog_probers(
    config: FleetConfig,
    peer_ids: set[str],
    trust_by_peer: Mapping[str, FederationTrust],
    *,
    clock: Callable[[], float] = time.time,
) -> dict[str, ForwardBacklogProber]:
    """Return a forward-backlog probe for each selected peer with a ``health`` block.

    Parameters
    ----------
    config : FleetConfig
        The validated configuration bound to this doctor run.
    peer_ids : set[str]
        Peers being diagnosed; other configured peers are not probed.
    trust_by_peer : Mapping[str, FederationTrust]
        The trust the doctor probes each peer through, with its client identity.
    clock : Callable[[], float], default=time.time
        UNIX epoch wall clock sampled before each trusted probe.

    Returns
    -------
    dict[str, ForwardBacklogProber]
        Probes keyed by peer id.

    Raises
    ------
    FleetTrustError
        If a probed peer's trust snapshot is unusable.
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
        peer_trust = trust_by_peer.get(peer.peer_id)
        if peer_trust is None:
            probers[peer.peer_id] = forward_backlog_prober(
                peer.uri,
                token_source=token_source,
                ssl_context=None,
            )
        else:
            probers[peer.peer_id] = _authorised_backlog_prober(
                peer.uri,
                peer_id=peer.peer_id,
                trust=peer_trust,
                token_source=token_source,
                clock=clock,
            )
    return probers
