# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — doctor command and maintenance live peer probe
"""Operator ``doctor`` CLI command and configured-peer maintenance probe."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

from synapse_fleet.doctor import DoctorReport, diagnose
from synapse_fleet.federation_trust import FederationTrust, FleetTrustError
from synapse_fleet.fleet_config import FleetConfig, FleetConfigError, load_fleet_config
from synapse_fleet.forward_backlog import render_forward_backlog
from synapse_fleet.forward_backlog_probes import configured_backlog_probers
from synapse_fleet.peer_identity_config import configured_signer
from synapse_fleet.peer_journal import JournalIntegrityError
from synapse_fleet.peer_transport_selection import (
    configured_trust,
    default_fetcher_factory,
    trust_dispatching_prober,
)
from synapse_fleet.pinned_transport import PinnedTransportError
from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.token_source import TokenFileSource, TokenSource, TokenSourceError
from synapse_fleet.wire_compatibility import render_wire_compatibility


def _doctor_trust_by_peer(
    links: list[PeerLink],
    trust: FederationTrust | None,
    config: FleetConfig | None,
) -> dict[str, FederationTrust]:
    """Return the trust each diagnosed peer is probed through.

    A peer's own ``trust`` pair in the versioned config wins, because it
    carries the client identity that peer requires. The global
    ``--trust-config`` pair covers every other diagnosed peer.
    """
    selected = {link.peer_id for link in links}
    trust_by_peer = {} if trust is None else dict.fromkeys(selected, trust)
    if config is not None:
        for peer in config.peers:
            if peer.peer_id not in selected:
                continue
            configured = configured_trust(peer)
            if configured is not None:
                trust_by_peer[peer.peer_id] = configured
    return trust_by_peer


def _doctor_config(args: argparse.Namespace) -> FleetConfig | None:
    """Load the optional versioned doctor configuration."""
    if args.config is None:
        return None
    return load_fleet_config(args.config, credentials_directory=args.credentials_dir)


def _validate_doctor_config_binding(args: argparse.Namespace, config: FleetConfig | None) -> None:
    """Bind explicit doctor coordinates to the versioned credential authority."""
    seen: set[str] = set()
    for peer_id, _uri in args.peer:
        if peer_id in seen:
            raise FleetConfigError(f"doctor --peer contains duplicate id {peer_id!r}")
        seen.add(peer_id)
    if config is None:
        return
    if args.local_id != config.local_id:
        raise FleetConfigError("doctor local_id disagrees with --config")
    if Path(args.state_dir).expanduser().absolute() != config.state_dir.absolute():
        raise FleetConfigError("doctor state_dir disagrees with --config")
    configured_peers = {peer.peer_id: peer.uri for peer in config.peers}
    for peer_id, uri in args.peer:
        configured_uri = configured_peers.get(peer_id)
        if configured_uri is None:
            raise FleetConfigError(f"doctor peer {peer_id!r} is absent from --config")
        if uri != configured_uri:
            raise FleetConfigError(f"doctor peer {peer_id!r} URI disagrees with --config")


def _doctor_token_sources(config: FleetConfig | None) -> dict[str, TokenSource]:
    """Resolve validated per-peer token sources from one bound config.

    Parameters
    ----------
    config : FleetConfig | None
        Bound versioned configuration, or ``None`` for the legacy surface.

    Returns
    -------
    dict[str, TokenSource]
        File-backed token source per configured peer id; empty without
        a config.

    Raises
    ------
    FleetConfigError
        If the config is unavailable or invalid.
    TokenSourceError
        If a configured token file is missing or unsafe.
    """
    if config is None:
        return {}
    sources: dict[str, TokenSource] = {}
    for peer in config.peers:
        if peer.token_file is None:
            continue
        source = TokenFileSource(path=peer.token_file, peer_id=peer.peer_id)
        source.read()
        sources[peer.peer_id] = source
    return sources


def run_doctor_command(args: argparse.Namespace) -> int:
    """Run one diagnosis pass and print the report.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``doctor`` arguments.

    Returns
    -------
    int
        ``0`` when status is current and every peer is healthy, ``1`` for
        status or peer warnings, ``2`` on bad configuration.
    """
    if args.credentials_dir is not None and args.config is None:
        print("error: doctor --credentials-dir requires --config", file=sys.stderr)
        return 2
    if bool(args.trust_config) != bool(args.federation_store):
        print(
            "error: --trust-config and --federation-store must be used together",
            file=sys.stderr,
        )
        return 2
    try:
        trust: FederationTrust | None = None
        if args.trust_config:
            trust = FederationTrust.load(
                federation_store=args.federation_store, trust_config=args.trust_config
            )
        config = _doctor_config(args)
        _validate_doctor_config_binding(args, config)
        signer = None if config is None else configured_signer(config)
        token_sources = _doctor_token_sources(config)
        links = [
            PeerLink(peer_id=peer_id, uri=uri, token_source=token_sources.get(peer_id))
            for peer_id, uri in args.peer
        ]
        trust_by_peer = _doctor_trust_by_peer(links, trust, config)
        tls_prober = trust_dispatching_prober(links, trust_by_peer)
        peer_domain_ids = (
            None
            if not trust_by_peer
            else {
                peer_id: peer_trust.snapshot_for(peer_id).peer.domain_id
                for peer_id, peer_trust in trust_by_peer.items()
            }
        )
        backlog_probers = (
            None
            if config is None
            else configured_backlog_probers(config, {link.peer_id for link in links}, trust_by_peer)
        )
    except (
        ValueError,
        FleetTrustError,
        FleetConfigError,
        TokenSourceError,
        PinnedTransportError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        report = asyncio.run(
            diagnose(
                local_id=args.local_id,
                links=links,
                state_dir=args.state_dir,
                fetcher_factory=default_fetcher_factory(
                    args.local_id, trust_by_peer=trust_by_peer, signer=signer
                ),
                federation_store=args.federation_store,
                peer_domain_ids=peer_domain_ids,
                tls_prober=tls_prober,
                max_clock_skew_seconds=args.max_clock_skew,
                backlog_probers=backlog_probers,
                max_forward_backlog_age=args.max_forward_backlog_age,
                max_status_age_seconds=args.max_status_age,
            )
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except JournalIntegrityError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report.to_dict(), sort_keys=True))
    else:
        if report.status_age_s is None:
            age = "never"
        elif report.status_age_s < 0:
            age = f"{-report.status_age_s:.0f}s in the future"
        else:
            age = f"{report.status_age_s:.0f}s ago"
        print(f"local_id: {report.local_id}  status: {age}  healthy: {report.healthy}")
        for warning in report.status_warnings:
            print(f"  ! {warning}")
        for peer in report.peers:
            reach = f"rtt={peer.rtt_ms:.0f}ms" if peer.reachable else "UNREACHABLE"
            skew = (
                f" skew={peer.clock_skew_seconds:+.1f}s"
                if peer.clock_skew_seconds is not None
                else ""
            )
            wire = render_wire_compatibility(peer.wire_compatibility, now=report.generated_at)
            print(f"  {peer.peer_id}: {reach} cursor={peer.cursor}{skew}{wire}")
            if peer.forward_backlog is not None:
                print(f"    forward backlog: {render_forward_backlog(peer.forward_backlog)}")
            for warning in peer.warnings:
                print(f"    ! {warning}")
    return 0 if report.healthy else 1


async def probe_configured_peers(config: FleetConfig) -> DoctorReport:
    """Probe each configured peer through its own pinned transport and identity."""
    diagnoses = []
    generated_at = time.time()
    signer = configured_signer(config)
    for peer in config.peers:
        trust = configured_trust(peer)
        trust_by_peer = {} if trust is None else {peer.peer_id: trust}
        link = PeerLink(
            peer_id=peer.peer_id,
            uri=peer.uri,
            token_source=(
                None
                if peer.token_file is None
                else TokenFileSource(path=peer.token_file, peer_id=peer.peer_id)
            ),
        )
        diagnosis = await diagnose(
            local_id=config.local_id,
            links=[link],
            state_dir=config.state_dir,
            fetcher_factory=default_fetcher_factory(
                config.local_id,
                trust_by_peer=trust_by_peer,
                signer=signer,
            ),
            federation_store=peer.federation_store,
            peer_domain_ids=(
                None
                if trust is None
                else {peer.peer_id: trust.snapshot_for(peer.peer_id).peer.domain_id}
            ),
            tls_prober=trust_dispatching_prober([link], trust_by_peer),
        )
        diagnoses.extend(diagnosis.peers)
    return DoctorReport(config.local_id, generated_at, None, diagnoses)
