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
import signal
import sys
import time
from collections.abc import Callable, Mapping
from functools import partial
from typing import cast
from urllib.parse import urlparse

from synapse_channel.core.federation_store import FederationRecord
from synapse_channel.core.multihub_follower import EventFetcher
from synapse_channel.core.multihub_transport import network_fetcher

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
from synapse_fleet.claim_forward_cli import configure_forward_parser, run_forward_command
from synapse_fleet.doctor import (
    DEFAULT_CLOCK_SKEW_WARN_SECONDS,
    TlsProber,
    default_tls_prober,
    diagnose,
)
from synapse_fleet.federation_trust import FederationTrust, FleetTrustError
from synapse_fleet.fleet_config import FleetConfigError
from synapse_fleet.journal_cli import configure_journal_parser, run_journal_command
from synapse_fleet.live_token_fetcher import LiveTokenFetcher
from synapse_fleet.live_trust_fetcher import LiveTrustFetcher
from synapse_fleet.observed_view import build_observed_view, render_observed_view
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal
from synapse_fleet.pinned_transport import pinned_tls_prober_from_pem
from synapse_fleet.sync_cli_config import (
    configure_config_parser,
    configure_sync_config_parser,
    resolve_sync_config,
    run_config_command,
)
from synapse_fleet.sync_cli_scheduling import (
    configure_sync_scheduling_parser,
    render_sync_progress,
)
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon
from synapse_fleet.sync_status import read_status
from synapse_fleet.token_source import StaticTokenSource, TokenSourceError


def _parse_peer(value: str) -> tuple[str, str]:
    """Split a ``PEER_ID=WS_URI`` argument.

    Parameters
    ----------
    value : str
        Raw argument.

    Returns
    -------
    tuple[str, str]
        Peer id and URI.

    Raises
    ------
    argparse.ArgumentTypeError
        If the argument lacks the ``=`` separator.
    """
    peer_id, separator, uri = value.partition("=")
    if not separator or not peer_id or not uri:
        raise argparse.ArgumentTypeError(f"expected PEER_ID=WS_URI, got {value!r}")
    return peer_id, uri


def _build_parser() -> argparse.ArgumentParser:
    """Construct the argument parser.

    Returns
    -------
    argparse.ArgumentParser
        Parser with the ``sync`` command group.
    """
    parser = argparse.ArgumentParser(
        prog="synapse-fleet",
        description="SYNAPSE fleet fabric operations (commercial tier)",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    configure_config_parser(commands)
    configure_forward_parser(commands)

    sync = commands.add_parser("sync", help="durable hub-to-hub synchronisation")
    actions = sync.add_subparsers(dest="action", required=True)

    run = actions.add_parser("run", help="run the sync daemon")
    configure_sync_config_parser(run)
    run.add_argument("--state-dir", default=None, help="deprecated daemon state directory")
    run.add_argument("--local-id", default=None, help="deprecated identity presented to peers")
    run.add_argument(
        "--peer",
        action="append",
        default=None,
        type=_parse_peer,
        metavar="PEER_ID=WS_URI",
        help="deprecated peer hub to follow (repeatable)",
    )
    run.add_argument(
        "--token",
        default=None,
        help="deprecated inline bearer token (process-visible; use config token_file)",
    )
    run.add_argument("--limit", type=int, default=None, help="deprecated events per poll page")
    run.add_argument(
        "--interval", type=float, default=None, help="deprecated seconds between cycles"
    )
    configure_sync_scheduling_parser(run)
    run.add_argument("--once", action="store_true", help="one replay+cycle, then exit")
    run.add_argument(
        "--federation-store",
        default=None,
        help="federation store file (required with --trust-config to gate each poll)",
    )
    run.add_argument(
        "--trust-config",
        default=None,
        help="operator trust config enabling the deny-by-default per-poll authoriser",
    )

    status = actions.add_parser("status", help="print the daemon's last snapshot")
    status.add_argument("--state-dir", required=True, help="daemon state directory")
    status.add_argument("--json", action="store_true", help="raw JSON output")

    doctor = commands.add_parser("doctor", help="diagnose the fleet deployment")
    doctor.add_argument("--state-dir", required=True, help="daemon state directory")
    doctor.add_argument("--local-id", required=True, help="fleet identity to diagnose")
    doctor.add_argument(
        "--peer",
        action="append",
        required=True,
        type=_parse_peer,
        metavar="PEER_ID=WS_URI",
        help="peer hub to diagnose (repeatable)",
    )
    doctor.add_argument("--token", default=None, help="bearer token for the peer hubs")
    doctor.add_argument(
        "--max-clock-skew",
        type=float,
        default=DEFAULT_CLOCK_SKEW_WARN_SECONDS,
        metavar="SECONDS",
        help="absolute peer clock skew, in seconds, past which the doctor warns",
    )
    doctor.add_argument(
        "--federation-store", default=None, help="federation store file for peering checks"
    )
    doctor.add_argument(
        "--trust-config",
        default=None,
        help="operator trust config; pinned peers are probed through their pinned certificate",
    )
    doctor.add_argument("--json", action="store_true", help="raw JSON output")

    observed = commands.add_parser(
        "observed", help="render peers' coordination state from the local mirror (advisory)"
    )
    observed.add_argument("--state-dir", required=True, help="daemon state directory")
    observed.add_argument("--json", action="store_true", help="raw JSON output")

    federation = commands.add_parser(
        "federation", help="key/certificate lifecycle for the federation store"
    )
    fed_actions = federation.add_subparsers(dest="fed_action", required=True)

    fed_list = fed_actions.add_parser("list", help="show each peering's rotation state")
    fed_list.add_argument("--federation-store", required=True, help="federation store file")
    fed_list.add_argument("--json", action="store_true", help="raw JSON output")

    for name, help_text in (
        ("add-pin", "accept a new certificate pin (rotation step one)"),
        ("remove-pin", "drop a certificate pin (rotation step three)"),
    ):
        action = fed_actions.add_parser(name, help=help_text)
        action.add_argument("--federation-store", required=True, help="federation store file")
        action.add_argument("--domain", required=True, help="peer trust-domain id")
        group = action.add_mutually_exclusive_group(required=True)
        group.add_argument("--certfile", help="certificate file to pin")
        group.add_argument("--pin", help="explicit sha256:<hex> pin")

    for name, help_text in (
        ("add-key", "accept a new signing-key id (key rotation step one)"),
        ("remove-key", "drop a signing-key id (key rotation step three)"),
        ("revoke", "revoke the peering (denied at the next poll of every follower)"),
        ("reinstate", "clear the peering's revocation"),
    ):
        action = fed_actions.add_parser(name, help=help_text)
        action.add_argument("--federation-store", required=True, help="federation store file")
        action.add_argument("--domain", required=True, help="peer trust-domain id")
        if name in ("add-key", "remove-key"):
            action.add_argument("--key-id", required=True, help="signing-key id")

    journal = commands.add_parser("journal", help="verify or repair the durable peer mirror")
    configure_journal_parser(journal)
    return parser


def _default_fetcher_factory(
    local_id: str,
    token: str | None,
    *,
    trust: FederationTrust | None = None,
    trust_by_peer: Mapping[str, FederationTrust] | None = None,
    clock: Callable[[], float] = time.time,
) -> Callable[[PeerLink], EventFetcher]:
    """Return the production fetcher factory over the core transport.

    Parameters
    ----------
    local_id : str
        Identity presented to peers.
    token : str | None
        Deprecated global compatibility token. A link's token or token source
        takes precedence.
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

    Returns
    -------
    Callable[[PeerLink], EventFetcher]
        Factory building one network fetcher per link.
    """

    def factory(link: PeerLink) -> EventFetcher:
        inline_token = link.token if link.token is not None else token
        token_source = link.token_source
        if token_source is None and inline_token is not None:
            token_source = StaticTokenSource(inline_token)
        peer_trust = trust_by_peer.get(link.peer_id) if trust_by_peer is not None else trust
        if peer_trust is not None:
            return LiveTrustFetcher(
                link=link,
                local_id=local_id,
                token_source=token_source,
                trust=peer_trust,
                authorisation_clock=clock,
            )
        return LiveTokenFetcher(
            link=link,
            local_id=local_id,
            token_source=token_source,
            fetcher_builder=network_fetcher,
        )

    return factory


async def _run_daemon(daemon: SyncDaemon, state_dir: str, once: bool) -> None:
    """Drive the daemon until stopped.

    Parameters
    ----------
    daemon : SyncDaemon
        Wired daemon.
    state_dir : str
        Status snapshot location.
    once : bool
        Run a single replay+cycle instead of looping.
    """
    stopping = {"flag": once}

    def _request_stop() -> None:
        stopping["flag"] = True

    loop = asyncio.get_running_loop()
    for signum in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(signum, _request_stop)
        except NotImplementedError:  # non-POSIX event loop
            break
    await daemon.run(state_dir=state_dir, stop=lambda: stopping["flag"], sleeper=asyncio.sleep)


def _trust_dispatching_prober(
    links: list[PeerLink],
    trust: FederationTrust | None,
) -> TlsProber | None:
    """Build a doctor TLS prober that honours per-peer certificate pins.

    Parameters
    ----------
    links : list[PeerLink]
        Diagnosed peers; each link's URI host/port keys the dispatch.
    trust : FederationTrust | None
        Operator trust config. Every supplied link must have a valid live
        snapshot; configured peers are probed through the certificates
        captured in that snapshot.

    Returns
    -------
    TlsProber | None
        Dispatching prober, or None without a trust config (the
        doctor then keeps its default prober).

    Raises
    ------
    FleetTrustError
        If any supplied peer is absent, revoked, inaccessible, or invalid.
    """
    if trust is None:
        return None
    pinned: dict[tuple[str, int], TlsProber] = {}
    for link in links:
        snapshot = trust.snapshot_for(link.peer_id)
        parsed = urlparse(link.uri)
        if parsed.hostname is None:
            continue
        key = (parsed.hostname, parsed.port or 443)
        pinned[key] = pinned_tls_prober_from_pem(
            snapshot.certificate_pem,
            source=", ".join(snapshot.peer.certfiles),
        )

    async def _probe(host: str, port: int) -> float | None:
        prober = pinned.get((host, port))
        if prober is None:
            return await default_tls_prober(host, port)
        return await prober(host, port)

    return _probe


def _run_doctor(args: argparse.Namespace) -> int:
    """Run one diagnosis pass and print the report.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``doctor`` arguments.

    Returns
    -------
    int
        ``0`` when every peer is healthy, ``1`` when any peer has a
        warning or is unreachable, ``2`` on bad configuration.
    """
    if bool(args.trust_config) and not bool(args.federation_store):
        print(
            "error: --trust-config requires --federation-store",
            file=sys.stderr,
        )
        return 2
    try:
        trust: FederationTrust | None = None
        if args.trust_config:
            trust = FederationTrust.load(
                federation_store=args.federation_store, trust_config=args.trust_config
            )
        links = [PeerLink(peer_id=peer_id, uri=uri, token=args.token) for peer_id, uri in args.peer]
        tls_prober = _trust_dispatching_prober(links, trust)
    except (ValueError, FleetTrustError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    report = asyncio.run(
        diagnose(
            local_id=args.local_id,
            links=links,
            state_dir=args.state_dir,
            fetcher_factory=_default_fetcher_factory(args.local_id, args.token, trust=trust),
            federation_store=args.federation_store,
            tls_prober=tls_prober,
            max_clock_skew_seconds=args.max_clock_skew,
        )
    )
    if args.json:
        print(json.dumps(report.to_dict(), sort_keys=True))
    else:
        age = "never" if report.status_age_s is None else f"{report.status_age_s:.0f}s ago"
        print(f"local_id: {report.local_id}  status: {age}  healthy: {report.healthy}")
        for peer in report.peers:
            reach = f"rtt={peer.rtt_ms:.0f}ms" if peer.reachable else "UNREACHABLE"
            skew = (
                f" skew={peer.clock_skew_seconds:+.1f}s"
                if peer.clock_skew_seconds is not None
                else ""
            )
            print(f"  {peer.peer_id}: {reach} cursor={peer.cursor}{skew}")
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
    if args.command == "journal":
        return run_journal_command(args)
    if args.command == "observed":
        try:
            view = asyncio.run(build_observed_view(args.state_dir))
        except JournalIntegrityError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(view.to_dict(), sort_keys=True))
        else:
            sys.stdout.write(render_observed_view(view))
        return 0
    if args.action == "status":
        snapshot = read_status(args.state_dir)
        if snapshot is None:
            print("no status snapshot yet (daemon not run?)", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(snapshot, sort_keys=True))
        else:
            print(f"local_id: {snapshot['local_id']}")
            peers = cast("list[dict[str, object]]", snapshot["peers"])
            for peer in peers:
                skew_value = peer.get("clock_skew_seconds")
                skew = f" skew={skew_value:+.1f}s" if isinstance(skew_value, int | float) else ""
                print(
                    f"  {peer['peer_id']}: cursor={peer['cursor']}"
                    f" failures={peer['consecutive_failures']}"
                    f" last_error={peer['last_error']}{skew}{render_sync_progress(peer)}"
                )
        return 0

    try:
        runtime = resolve_sync_config(args)
        daemon = SyncDaemon(
            local_id=runtime.local_id,
            links=runtime.links,
            journal=PeerJournal(runtime.state_dir),
            fetcher_factory=_default_fetcher_factory(
                runtime.local_id,
                None,
                trust_by_peer=runtime.trust_by_peer,
            ),
            drain_budget=runtime.drain_budget,
            max_concurrency=runtime.max_concurrency,
        )
        asyncio.run(_run_daemon(daemon, runtime.state_dir, runtime.once))
    except (
        ValueError,
        JournalIntegrityError,
        FleetTrustError,
        FleetConfigError,
        TokenSourceError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0
