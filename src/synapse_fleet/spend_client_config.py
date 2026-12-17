# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — configure the spend client for a pool owner
"""Assemble the owner transport from the peer and Fleet configuration."""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

from synapse_channel.federation_api.spend import Connector as SpendConnector

from synapse_fleet.claim_forwarding import RetryPolicy
from synapse_fleet.federation_trust import FederationTrust
from synapse_fleet.fleet_config import FleetConfig, PeerConfig
from synapse_fleet.peer_identity_config import configured_signer
from synapse_fleet.pinned_transport import pinned_connector_from_pem
from synapse_fleet.spend_client import ResilientSpendClient, spend_connector
from synapse_fleet.spend_revocations import RevocationStore
from synapse_fleet.token_source import TokenFileSource


def _connector(
    peer: PeerConfig,
    *,
    clock: Callable[[], float] = time.time,
) -> SpendConnector | None:
    """Build the peer connector and recheck trust on each connection."""
    if peer.trust_config is None or peer.federation_store is None:
        return None
    trust = FederationTrust.load(
        federation_store=peer.federation_store,
        trust_config=peer.trust_config,
        client_certificate_file=peer.client_certificate_file,
        client_key_file=peer.client_key_file,
    )
    snapshot = trust.authorised_snapshot_for(peer.peer_id, clock=clock)
    current_generation = snapshot.generation
    inner = pinned_connector_from_pem(
        snapshot.certificate_pem,
        source=", ".join(snapshot.peer.certfiles),
        client_certificate_pem=snapshot.client_certificate_pem,
        client_key_pem=snapshot.client_key_pem,
    )

    @asynccontextmanager
    async def _authorised_connect(uri: str) -> AsyncIterator[object]:
        nonlocal current_generation, inner
        live = trust.authorised_snapshot_for(peer.peer_id, clock=clock)
        if live.generation != current_generation:
            inner = pinned_connector_from_pem(
                live.certificate_pem,
                source=", ".join(live.peer.certfiles),
                client_certificate_pem=live.client_certificate_pem,
                client_key_pem=live.client_key_pem,
            )
            current_generation = live.generation
        async with inner(uri) as socket:
            yield socket

    return spend_connector(_authorised_connect)


def spend_client_for(
    config: FleetConfig,
    peer: PeerConfig,
    *,
    retry: RetryPolicy,
    timeout: float,
    max_clock_skew: float = 30.0,
) -> ResilientSpendClient:
    """Return the spend client that reaches ``peer`` with its configured credentials.

    Parameters
    ----------
    config : FleetConfig
        Validated Fleet configuration (``local_id`` and identity key).
    peer : PeerConfig
        The pool owner. Its peer id is the owner's hub id: a grant is usable only when
        the latest verified revocation of its pool, if any, names that hub.
    retry : RetryPolicy
        Bounded transport retries.
    timeout : float
        Seconds per attempt.
    max_clock_skew : float, default=30.0
        Seconds before expiry within which a grant is not usable.

    Returns
    -------
    ResilientSpendClient
        A client using the peer's token, the identity signer and the pinned connector.
        It reads the config's revocation store again at classification time; without
        the config's ``spend`` section it refuses to reserve.
    """
    spend = config.spend
    store = (
        RevocationStore(spend.revocation_store, keys=spend.revocation_keys)
        if spend is not None
        else None
    )
    token = (
        TokenFileSource(peer.token_file, peer.peer_id).read().value
        if peer.token_file is not None
        else None
    )
    if store is not None:
        store.load()  # a corrupt store refuses before any request is sent
    return ResilientSpendClient(
        uri=peer.uri,
        local_id=config.local_id,
        owner_hub_id=peer.peer_id,  # a peer's id is its hub id
        connector=_connector(peer),
        signer=configured_signer(config),
        token=token,
        retry=retry,
        # Read and verify the store again at classification time, so a revocation recorded
        # while the reply was delayed still applies.
        revocations=store.load if store is not None else None,
        timeout=timeout,
        max_clock_skew_seconds=max_clock_skew,
    )
