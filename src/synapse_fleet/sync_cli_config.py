# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — runtime-config CLI adapter
"""Keep versioned config resolution and legacy conversion out of the root CLI."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Mapping
from dataclasses import dataclass

from synapse_channel.federation_api.identity import (
    PeerRegistrationSigner,
)

from synapse_fleet.argparse_types import SubParsers
from synapse_fleet.federation_trust import FederationTrust, FleetTrustError
from synapse_fleet.finite_numbers import finite_float
from synapse_fleet.fleet_config import (
    FleetConfig,
    FleetConfigError,
    load_fleet_config,
)
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.licence_gate import LicenceError, verify_licence
from synapse_fleet.peer_drain import (
    DEFAULT_MAX_DRAIN_EVENTS,
    DEFAULT_MAX_DRAIN_PAGES,
    DEFAULT_MAX_DRAIN_SECONDS,
    DrainBudget,
)
from synapse_fleet.peer_identity_config import configured_signer
from synapse_fleet.sync_cli_scheduling import DEFAULT_MAX_CONCURRENCY
from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.token_source import TokenFileSource, TokenSourceError

DEFAULT_BATCH_LIMIT = 500
DEFAULT_POLL_INTERVAL = 5.0


@dataclass(frozen=True)
class ResolvedSyncConfig:
    """Runtime wiring resolved from one strict or deprecated config path.

    Attributes
    ----------
    local_id : str
        Identity presented to peer hubs.
    state_dir : str
        Durable state directory.
    links : tuple[PeerLink, ...]
        Per-peer URI, credential source, cadence, and page limit.
    trust_by_peer : Mapping[str, FederationTrust]
        Per-peer live trust loaders; absent keys are ungated.
    drain_budget : DrainBudget
        Per-cycle work limits.
    max_concurrency : int
        Shared peer-worker ceiling.
    journal_policy : JournalPolicy
        Immutable-segment rotation limits.
    once : bool
        Whether the daemon exits after its first cycle.
    signer : PeerRegistrationSigner | None, default=None
        The configured identity key signing every pull frame, or ``None``.
    """

    local_id: str
    state_dir: str
    links: tuple[PeerLink, ...]
    trust_by_peer: Mapping[str, FederationTrust]
    drain_budget: DrainBudget
    max_concurrency: int
    journal_policy: JournalPolicy
    once: bool
    signer: PeerRegistrationSigner | None = None


def configure_config_parser(commands: SubParsers) -> None:
    """Register the top-level ``config validate`` command.

    Parameters
    ----------
    commands : SubParsers
        Root command collection.
    """
    config = commands.add_parser("config", help="validate versioned fleet configuration")
    actions = config.add_subparsers(dest="config_action", required=True)
    validate = actions.add_parser("validate", help="validate schema, trust, and token files")
    validate.add_argument("path", help="versioned Fleet JSON document")
    validate.add_argument(
        "--credentials-dir",
        default=None,
        help="systemd credential directory used to resolve credential:NAME references",
    )


def configure_sync_config_parser(parser: argparse.ArgumentParser) -> None:
    """Add the preferred versioned config entry point to ``sync run``.

    Parameters
    ----------
    parser : argparse.ArgumentParser
        Existing ``sync run`` parser.
    """
    parser.add_argument(
        "--config",
        default=None,
        help="versioned per-peer Fleet JSON (preferred; do not mix with legacy flags)",
    )
    parser.add_argument(
        "--credentials-dir",
        default=None,
        help=argparse.SUPPRESS,
    )


def _load_peer_trust(config: FleetConfig) -> dict[str, FederationTrust]:
    """Load and share identical per-peer trust-reference pairs."""
    cache: dict[tuple[str, str, str, str], FederationTrust] = {}
    trust_by_peer: dict[str, FederationTrust] = {}
    for peer in config.peers:
        if peer.trust_config is None or peer.federation_store is None:
            continue
        key = (
            str(peer.federation_store),
            str(peer.trust_config),
            "" if peer.client_certificate_file is None else str(peer.client_certificate_file),
            "" if peer.client_key_file is None else str(peer.client_key_file),
        )
        if key not in cache:
            cache[key] = FederationTrust.load(
                federation_store=peer.federation_store,
                trust_config=peer.trust_config,
                client_certificate_file=peer.client_certificate_file,
                client_key_file=peer.client_key_file,
            )
        trust_by_peer[peer.peer_id] = cache[key]
    return trust_by_peer


def _runtime_from_config(config: FleetConfig, *, once: bool) -> ResolvedSyncConfig:
    """Validate live inputs and project strict config into daemon wiring."""
    verify_licence(
        config.licence_file,
        config.licence_trust_store,
        required_hubs=len(config.peers) + 1,
    )
    links: list[PeerLink] = []
    for peer in config.peers:
        token_source = (
            TokenFileSource(path=peer.token_file, peer_id=peer.peer_id)
            if peer.token_file is not None
            else None
        )
        if token_source is not None:
            token_source.read()
        links.append(
            PeerLink(
                peer_id=peer.peer_id,
                uri=peer.uri,
                token_source=token_source,
                batch_limit=peer.limit,
                poll_interval=peer.interval,
            )
        )
    scheduler = config.scheduler
    return ResolvedSyncConfig(
        local_id=config.local_id,
        state_dir=str(config.state_dir),
        links=tuple(links),
        trust_by_peer=_load_peer_trust(config),
        drain_budget=DrainBudget(
            max_pages=scheduler.max_pages,
            max_events=scheduler.max_events,
            max_seconds=scheduler.max_peer_seconds,
        ),
        max_concurrency=scheduler.max_concurrency,
        journal_policy=config.journal,
        once=once,
        signer=configured_signer(config),
    )


def _legacy_int(args: argparse.Namespace, name: str, default: int) -> int:
    """Return one integer legacy argument or its compatibility default."""
    value: object = getattr(args, name)
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise FleetConfigError(f"--{name.replace('_', '-')} must be an integer")
    return value


def _legacy_float(args: argparse.Namespace, name: str, default: float) -> float:
    """Return one numeric legacy argument or its compatibility default."""
    value: object = getattr(args, name)
    if value is None:
        return default
    number = finite_float(value)
    if number is None:
        raise FleetConfigError(f"--{name.replace('_', '-')} must be a finite number")
    return number


def _runtime_from_legacy(args: argparse.Namespace) -> ResolvedSyncConfig:
    """Convert all deprecated flags through one auditable compatibility path."""
    if not args.state_dir or not args.local_id or not args.peer:
        raise FleetConfigError(
            "legacy sync flags require --state-dir, --local-id, and at least one --peer"
        )
    seen_peer_ids: set[str] = set()
    for peer_id, _uri in args.peer:
        if peer_id in seen_peer_ids:
            raise FleetConfigError(f"legacy sync --peer contains duplicate id {peer_id!r}")
        seen_peer_ids.add(peer_id)
    print(
        "warning: legacy sync flags are deprecated; use --config with per-peer token_file",
        file=sys.stderr,
    )
    limit = _legacy_int(args, "limit", DEFAULT_BATCH_LIMIT)
    interval = _legacy_float(args, "interval", DEFAULT_POLL_INTERVAL)
    links = tuple(
        PeerLink(
            peer_id=peer_id,
            uri=uri,
            batch_limit=limit,
            poll_interval=interval,
        )
        for peer_id, uri in args.peer
    )
    licence_file = getattr(args, "licence_file", None)
    licence_trust_store = getattr(args, "licence_trust_store", None)
    if not licence_file or not licence_trust_store:
        raise FleetConfigError("legacy sync flags require --licence-file and --licence-trust-store")
    verify_licence(
        licence_file,
        licence_trust_store,
        required_hubs=len(links) + 1,
    )
    if bool(args.trust_config) != bool(args.federation_store):
        raise FleetConfigError("--trust-config and --federation-store must be used together")
    trust_by_peer: dict[str, FederationTrust] = {}
    if args.trust_config:
        trust = FederationTrust.load(
            federation_store=args.federation_store,
            trust_config=args.trust_config,
        )
        trust_by_peer = {link.peer_id: trust for link in links}
    max_pages = _legacy_int(args, "max_pages", DEFAULT_MAX_DRAIN_PAGES)
    max_events = _legacy_int(args, "max_events", DEFAULT_MAX_DRAIN_EVENTS)
    max_seconds = _legacy_float(args, "max_peer_seconds", DEFAULT_MAX_DRAIN_SECONDS)
    max_concurrency = _legacy_int(args, "max_concurrency", DEFAULT_MAX_CONCURRENCY)
    return ResolvedSyncConfig(
        local_id=args.local_id,
        state_dir=args.state_dir,
        links=links,
        trust_by_peer=trust_by_peer,
        drain_budget=DrainBudget(
            max_pages=max_pages,
            max_events=max_events,
            max_seconds=max_seconds,
        ),
        max_concurrency=max_concurrency,
        journal_policy=JournalPolicy(),
        once=args.once,
    )


def _configured_legacy_flags(args: argparse.Namespace) -> list[str]:
    """Return legacy flags explicitly populated beside ``--config``."""
    names = (
        "state_dir",
        "local_id",
        "peer",
        "limit",
        "interval",
        "federation_store",
        "trust_config",
        "licence_file",
        "licence_trust_store",
        "max_concurrency",
        "max_pages",
        "max_events",
        "max_peer_seconds",
    )
    return [name for name in names if getattr(args, name) is not None]


def resolve_sync_config(args: argparse.Namespace) -> ResolvedSyncConfig:
    """Resolve preferred config or the single deprecated conversion path.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``sync run`` arguments.

    Returns
    -------
    ResolvedSyncConfig
        Validated daemon wiring.

    Raises
    ------
    FleetConfigError
        If preferred and legacy surfaces are mixed or configuration is invalid.
    """
    if args.config is None:
        if getattr(args, "credentials_dir", None) is not None:
            raise FleetConfigError("sync run --credentials-dir requires --config")
        return _runtime_from_legacy(args)
    mixed = _configured_legacy_flags(args)
    if mixed:
        rendered = ", ".join(f"--{name.replace('_', '-')}" for name in mixed)
        raise FleetConfigError(f"--config cannot be combined with legacy flags: {rendered}")
    config = load_fleet_config(args.config, credentials_directory=args.credentials_dir)
    return _runtime_from_config(config, once=args.once)


def run_config_command(args: argparse.Namespace) -> int:
    """Validate one config, including live trust and token-file inputs.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``config validate`` arguments.

    Returns
    -------
    int
        ``0`` when valid, ``2`` with a redaction-safe diagnostic otherwise.
    """
    try:
        config = load_fleet_config(args.path, credentials_directory=args.credentials_dir)
        runtime = _runtime_from_config(config, once=False)
    except (FleetConfigError, FleetTrustError, LicenceError, TokenSourceError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(
        f"valid fleet config version {config.version}: "
        f"local_id={runtime.local_id!r}, peers={len(runtime.links)}"
    )
    return 0
