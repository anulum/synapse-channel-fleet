# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — operator CLI
"""``synapse-fleet`` — the fleet operator surface.

A separate binary by design: the open-source ``synapse`` CLI's surface
taxonomy stays untouched, and the fleet package only calls core library
APIs. ``sync run`` operates the durable daemon; ``sync status`` reads the
last snapshot one-shot.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import sys
import time
from collections.abc import Callable, Mapping
from functools import partial
from pathlib import Path
from urllib.parse import urlparse

from synapse_channel.federation_api import (
    EventFetcher,
    FederationRecord,
    PeerRegistrationSigner,
    network_fetcher,
)

from synapse_fleet.attachment_cli import run_attachment_command
from synapse_fleet.cert_lifecycle import (
    CertLifecycleError,
    RotationState,
    add_certificate_pin,
    add_signing_key,
    apply_to_store,
    load_rotation_states,
    pin_for_certfile,
    remove_certificate_pin,
    remove_signing_key,
    set_revoked,
)
from synapse_fleet.claim_forward_cli import run_forward_command
from synapse_fleet.daemon_lifecycle import run_daemon as _drive_daemon
from synapse_fleet.doctor import (
    DoctorReport,
    TlsProber,
    default_tls_prober,
    diagnose,
)
from synapse_fleet.federation_trust import FederationTrust, FleetTrustError
from synapse_fleet.fleet_cli_parser import build_parser as _build_parser
from synapse_fleet.fleet_config import (
    FleetConfig,
    FleetConfigError,
    PeerConfig,
    load_fleet_config,
)
from synapse_fleet.fleet_health import (
    DEFAULT_MAX_STATUS_AGE_SECONDS,
    FleetHealthError,
    build_configured_fleet_health,
    build_fleet_health,
    render_fleet_health,
)
from synapse_fleet.forward_backlog import render_forward_backlog
from synapse_fleet.forward_backlog_probes import configured_backlog_probers
from synapse_fleet.incident_cli import run_incident_command
from synapse_fleet.journal_cli import run_journal_command
from synapse_fleet.licence_gate import LicenceError, verify_licence
from synapse_fleet.live_token_fetcher import LiveTokenFetcher
from synapse_fleet.live_trust_fetcher import LiveTrustFetcher
from synapse_fleet.maintenance_cli import run_maintenance_command
from synapse_fleet.observed_export import export_observed
from synapse_fleet.observed_view import build_observed_view, render_observed_view
from synapse_fleet.ops_cli import run_ops_command
from synapse_fleet.otel_cli import run_otel_command
from synapse_fleet.peer_identity_config import configured_signer
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal
from synapse_fleet.pinned_transport import PinnedTransportError, pinned_tls_prober_from_pem
from synapse_fleet.pool_adverts import (
    PoolAdvice,
    advise_pools,
    fold_pool_adverts,
    mirrored_events,
    render_pool_advice,
)
from synapse_fleet.pool_live import live_report
from synapse_fleet.spend_cli import run_spend_command
from synapse_fleet.sync_cli_config import resolve_sync_config, run_config_command
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon
from synapse_fleet.sync_status_cli import run_sync_status
from synapse_fleet.token_source import (
    StaticTokenSource,
    TokenFileSource,
    TokenSource,
    TokenSourceError,
)
from synapse_fleet.wire_compatibility import render_wire_compatibility

_run_daemon = _drive_daemon


def _default_fetcher_factory(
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
    trust : FederationTrust | None
        When set, each link's fetcher carries the deny-by-default per-poll
        authoriser built for that peer, and a peer with a pinned
        certificate is reached only through the pinned TLS connector;
        without it the fetcher runs ungated (single-hub / trusted-LAN
        default).
    trust_by_peer : Mapping[str, FederationTrust] | None
        Preferred per-peer live trust loaders from the versioned config.
    clock : Callable[[], float]
        Wall clock in UNIX epoch seconds passed to the authoriser and
        re-sampled per poll. Persisted peering expiries use the same clock
        domain; monotonic time is reserved for duration measurement.
    signer : PeerRegistrationSigner | None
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


def _trust_dispatching_prober(
    links: list[PeerLink],
    trust_by_peer: Mapping[str, FederationTrust],
) -> TlsProber | None:
    """Build a doctor TLS prober that honours per-peer certificate pins.

    Parameters
    ----------
    links : list[PeerLink]
        Diagnosed peers; each link's URI host/port keys the dispatch.
    trust_by_peer : Mapping[str, FederationTrust]
        Trust per peer id. Every link named here must have a valid live
        snapshot and is probed through the certificates and client identity
        captured in that snapshot; other links use the default prober.

    Returns
    -------
    TlsProber | None
        Dispatching prober, or None without any trust (the doctor then
        keeps its default prober).

    Raises
    ------
    FleetTrustError
        If any trusted peer is absent, revoked, inaccessible, or invalid.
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
        pinned[key] = pinned_tls_prober_from_pem(
            snapshot.certificate_pem,
            source=", ".join(snapshot.peer.certfiles),
            client_certificate_pem=snapshot.client_certificate_pem,
            client_key_pem=snapshot.client_key_pem,
        )

    async def _probe(host: str, port: int) -> float | None:
        """Probe the selected snapshot pin or the default transport for this endpoint."""
        prober = pinned.get((host, port))
        if prober is None:
            return await default_tls_prober(host, port)
        return await prober(host, port)

    return _probe


def _configured_trust(peer: PeerConfig) -> FederationTrust | None:
    """Load one configured peer's own trust pair with its client identity."""
    if peer.trust_config is None or peer.federation_store is None:
        return None
    return FederationTrust.load(
        federation_store=peer.federation_store,
        trust_config=peer.trust_config,
        client_certificate_file=peer.client_certificate_file,
        client_key_file=peer.client_key_file,
    )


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
            configured = _configured_trust(peer)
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


def _run_doctor(args: argparse.Namespace) -> int:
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
        tls_prober = _trust_dispatching_prober(links, trust_by_peer)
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
                fetcher_factory=_default_fetcher_factory(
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


def _print_rotation_state(state: RotationState) -> None:
    """Print one rotation state as an operator line."""
    expiry = "never"
    if state.days_until_expiry is not None:
        expiry = f"{state.days_until_expiry:.1f}d"
    flag = " REVOKED" if state.revoked else ""
    print(
        f"{state.domain_id}: pins={len(state.certificate_pins)}"
        f" keys={len(state.signing_key_ids)} expiry={expiry}{flag}"
    )


def _rotation_state_to_dict(state: RotationState) -> dict[str, object]:
    """Return a JSON-shaped mapping of a rotation state."""
    return {
        "domain_id": state.domain_id,
        "certificate_pins": list(state.certificate_pins),
        "signing_key_ids": list(state.signing_key_ids),
        "expires_at": state.expires_at,
        "days_until_expiry": state.days_until_expiry,
        "revoked": state.revoked,
    }


def _federation_mutation(
    args: argparse.Namespace,
) -> Callable[[FederationRecord], FederationRecord]:
    """Build the record transform for a mutating federation action.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``federation`` arguments (not ``list``).

    Returns
    -------
    Callable[[FederationRecord], FederationRecord]
        The lifecycle transform to apply.

    Raises
    ------
    CertLifecycleError
        If a pin cannot be computed from the given certificate.
    """
    if args.fed_action == "add-pin":
        pin = args.pin if args.pin else pin_for_certfile(args.certfile)
        return partial(add_certificate_pin, pin=pin)
    if args.fed_action == "remove-pin":
        pin = args.pin if args.pin else pin_for_certfile(args.certfile)
        return partial(remove_certificate_pin, pin=pin)
    if args.fed_action == "add-key":
        return partial(add_signing_key, key_id=args.key_id)
    if args.fed_action == "remove-key":
        return partial(remove_signing_key, key_id=args.key_id)
    return partial(set_revoked, revoked=args.fed_action == "revoke")


def _run_federation(args: argparse.Namespace) -> int:
    """Run one federation lifecycle action.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``federation`` arguments.

    Returns
    -------
    int
        ``0`` on success, ``1`` on a lifecycle error.
    """
    try:
        if args.fed_action == "list":
            states = load_rotation_states(args.federation_store, now=time.time())
            if args.json:
                print(json.dumps([_rotation_state_to_dict(s) for s in states], sort_keys=True))
            else:
                for state in states:
                    _print_rotation_state(state)
            return 0

        result = apply_to_store(
            args.federation_store, args.domain, _federation_mutation(args), now=time.time()
        )
    except CertLifecycleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    _print_rotation_state(result)
    return 0


def _run_observed(args: argparse.Namespace) -> int:
    """Render the persisted observed coordination view.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``observed`` command arguments.

    Returns
    -------
    int
        ``0`` after rendering, or ``1`` when journal integrity prevents a
        trustworthy view.
    """
    try:
        if bool(args.export_file) != bool(args.source_id):
            raise ValueError("--export-file and --source-id must be supplied together")
        if args.export_file:
            asyncio.run(export_observed(args.state_dir, args.export_file, args.source_id))
            return 0
        view = asyncio.run(build_observed_view(args.state_dir))
    except (JournalIntegrityError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(view.to_dict(), sort_keys=True))
    else:
        sys.stdout.write(render_observed_view(view))
    return 0


def _run_pools(args: argparse.Namespace) -> int:
    """Rank advertised pools from the local mirror (journal-only advertisements).

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``pools`` command arguments.

    Returns
    -------
    int
        ``0`` after rendering, ``1`` when journal integrity prevents a trustworthy
        view, or ``2`` for an invalid ``--max-age`` or, with ``--live``, an
        invalid configuration, licence or read budget.
    """
    try:
        fold = fold_pool_adverts(mirrored_events(args.state_dir))
    except (JournalIntegrityError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    try:
        advice = advise_pools(
            fold,
            now=time.time(),
            project=args.project,
            capability=args.capability,
            resource_kind=args.resource_kind,
            unit=args.unit,
            max_age_seconds=args.max_age,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.live:
        return _write_pools_live(args, advice)
    if args.json:
        print(json.dumps(advice.to_dict(), sort_keys=True))
    else:
        sys.stdout.write(render_pool_advice(advice))
    return 0


def _write_pools_live(args: argparse.Namespace, advice: PoolAdvice) -> int:
    """Render the advice with the owners' live readings of the linked pools."""
    try:
        if not args.config:
            raise FleetConfigError("--live needs --config, which holds the peers and pool_links")
        if isinstance(args.attempts, bool) or args.attempts < 1:
            raise FleetConfigError("--attempts must be at least 1")
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            raise FleetConfigError("--timeout must be a positive number")
        config = load_fleet_config(args.config, credentials_directory=args.credentials_dir)
        verify_licence(
            config.licence_file, config.licence_trust_store, required_hubs=len(config.peers) + 1
        )
        # Every owner read signs with the one configured identity: an unusable key is a
        # configuration refusal here, not a failure of each pool's owner.
        configured_signer(config)
    except (FleetConfigError, LicenceError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(
        live_report(advice, config, timeout=args.timeout, attempts=args.attempts, as_json=args.json)
    )
    return 0


def _run_health(args: argparse.Namespace) -> int:
    """Render content-minimized health from the local retained mirrors."""
    if not args.config:
        configured_options = [
            option
            for option, value in (
                ("--credentials-dir", args.credentials_dir),
                ("--max-status-age", args.max_status_age),
            )
            if value is not None
        ]
        if configured_options:
            joined_options = ", ".join(configured_options)
            print(
                "error: health --state-dir does not accept configured-readiness "
                f"options: {joined_options}; use --config",
                file=sys.stderr,
            )
            return 2
    try:
        if args.config:
            report = build_configured_fleet_health(
                args.config,
                credentials_directory=(
                    None if args.credentials_dir is None else Path(args.credentials_dir)
                ),
                max_status_age=(
                    DEFAULT_MAX_STATUS_AGE_SECONDS
                    if args.max_status_age is None
                    else args.max_status_age
                ),
            )
        else:
            report = build_fleet_health(args.state_dir)
    except (FleetConfigError, FleetHealthError, JournalIntegrityError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report.to_dict(), sort_keys=True))
    else:
        sys.stdout.write(render_fleet_health(report))
    return 0 if report.level == "green" else 1


async def _maintenance_probe(config: FleetConfig) -> DoctorReport:
    """Probe each configured peer through its own pinned transport and identity."""
    diagnoses = []
    generated_at = time.time()
    signer = configured_signer(config)
    for peer in config.peers:
        trust = _configured_trust(peer)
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
            fetcher_factory=_default_fetcher_factory(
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
            tls_prober=_trust_dispatching_prober([link], trust_by_peer),
        )
        diagnoses.extend(diagnosis.peers)
    return DoctorReport(config.local_id, generated_at, None, diagnoses)


def main(argv: list[str] | None = None) -> int:
    """Run one fleet CLI action.

    Parameters
    ----------
    argv : list[str] | None
        Argument vector; defaults to ``sys.argv[1:]``.

    Returns
    -------
    int
        ``0`` on success, ``1`` on a domain error, ``2`` on bad
        configuration.
    """
    args = _build_parser().parse_args(argv)
    if args.command == "config":
        return run_config_command(args)
    if args.command == "forward":
        return run_forward_command(args)
    if args.command == "doctor":
        return _run_doctor(args)
    if args.command == "federation":
        return _run_federation(args)
    if args.command == "incident":
        return run_incident_command(args)
    if args.command == "journal":
        return run_journal_command(args)
    if args.command == "health":
        return _run_health(args)
    if args.command == "maintenance":
        return run_maintenance_command(args, live_probe=_maintenance_probe)
    if args.command == "spend":
        return run_spend_command(args)
    if args.command == "pools":
        return _run_pools(args)
    if args.command == "observed":
        return _run_observed(args)
    if args.command == "otel":
        return run_otel_command(args)
    if args.command == "attachment":
        return run_attachment_command(args)
    if args.command == "ops":
        return run_ops_command(args)
    if args.action == "status":
        return run_sync_status(args.state_dir, json_output=args.json)

    try:
        runtime = resolve_sync_config(args)
        daemon = SyncDaemon(
            local_id=runtime.local_id,
            links=runtime.links,
            journal=PeerJournal(runtime.state_dir, policy=runtime.journal_policy),
            fetcher_factory=_default_fetcher_factory(
                runtime.local_id,
                trust_by_peer=runtime.trust_by_peer,
                signer=runtime.signer,
            ),
            drain_budget=runtime.drain_budget,
            max_concurrency=runtime.max_concurrency,
        )
        asyncio.run(
            _run_daemon(
                daemon,
                runtime.state_dir,
                runtime.once,
                args.observed_export_file,
                args.observed_source_id,
            )
        )
    except (
        ValueError,
        JournalIntegrityError,
        FleetTrustError,
        FleetConfigError,
        LicenceError,
        TokenSourceError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0
