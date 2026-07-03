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
from collections.abc import Callable
from typing import cast

from synapse_channel.core.multihub_follower import EventFetcher
from synapse_channel.core.multihub_transport import network_fetcher

from synapse_fleet.doctor import diagnose
from synapse_fleet.federation_trust import FederationTrust, FleetTrustError
from synapse_fleet.observed_view import build_observed_view, render_observed_view
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon
from synapse_fleet.sync_status import read_status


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

    sync = commands.add_parser("sync", help="durable hub-to-hub synchronisation")
    actions = sync.add_subparsers(dest="action", required=True)

    run = actions.add_parser("run", help="run the sync daemon")
    run.add_argument("--state-dir", required=True, help="daemon state directory")
    run.add_argument("--local-id", required=True, help="identity presented to peers")
    run.add_argument(
        "--peer",
        action="append",
        required=True,
        type=_parse_peer,
        metavar="PEER_ID=WS_URI",
        help="peer hub to follow (repeatable)",
    )
    run.add_argument("--token", default=None, help="bearer token for the peer hubs")
    run.add_argument("--limit", type=int, default=500, help="events per poll page")
    run.add_argument("--interval", type=float, default=5.0, help="seconds between cycles")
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
        "--federation-store", default=None, help="federation store file for peering checks"
    )
    doctor.add_argument("--json", action="store_true", help="raw JSON output")

    observed = commands.add_parser(
        "observed", help="render peers' coordination state from the local mirror (advisory)"
    )
    observed.add_argument("--state-dir", required=True, help="daemon state directory")
    observed.add_argument("--json", action="store_true", help="raw JSON output")
    return parser


def _default_fetcher_factory(
    local_id: str,
    token: str | None,
    *,
    trust: FederationTrust | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> Callable[[PeerLink], EventFetcher]:
    """Return the production fetcher factory over the core transport.

    Parameters
    ----------
    local_id : str
        Identity presented to peers.
    token : str | None
        Bearer token forwarded to every peer connection.
    trust : FederationTrust | None
        When set, each link's fetcher carries the deny-by-default per-poll
        authoriser built for that peer; without it the fetcher runs
        ungated (single-hub / trusted-LAN default).
    clock : Callable[[], float]
        Monotonic clock passed to the authoriser (re-sampled per poll).

    Returns
    -------
    Callable[[PeerLink], EventFetcher]
        Factory building one network fetcher per link.
    """

    def factory(link: PeerLink) -> EventFetcher:
        authoriser = None if trust is None else trust.authoriser_for(link.peer_id, clock)
        return network_fetcher(
            link.uri,
            local_id=local_id,
            token=token,
            limit=link.batch_limit,
            authoriser=authoriser,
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
    try:
        links = [PeerLink(peer_id=peer_id, uri=uri, token=args.token) for peer_id, uri in args.peer]
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    report = asyncio.run(
        diagnose(
            local_id=args.local_id,
            links=links,
            state_dir=args.state_dir,
            fetcher_factory=_default_fetcher_factory(args.local_id, args.token),
            federation_store=args.federation_store,
        )
    )
    if args.json:
        print(json.dumps(report.to_dict(), sort_keys=True))
    else:
        age = "never" if report.status_age_s is None else f"{report.status_age_s:.0f}s ago"
        print(f"local_id: {report.local_id}  status: {age}  healthy: {report.healthy}")
        for peer in report.peers:
            reach = f"rtt={peer.rtt_ms:.0f}ms" if peer.reachable else "UNREACHABLE"
            print(f"  {peer.peer_id}: {reach} cursor={peer.cursor}")
            for warning in peer.warnings:
                print(f"    ! {warning}")
    return 0 if report.healthy else 1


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
    if args.command == "doctor":
        return _run_doctor(args)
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
                print(
                    f"  {peer['peer_id']}: cursor={peer['cursor']}"
                    f" failures={peer['consecutive_failures']}"
                    f" last_error={peer['last_error']}"
                )
        return 0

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
        links = [
            PeerLink(
                peer_id=peer_id,
                uri=uri,
                token=args.token,
                batch_limit=args.limit,
                poll_interval=args.interval,
            )
            for peer_id, uri in args.peer
        ]
        daemon = SyncDaemon(
            local_id=args.local_id,
            links=links,
            journal=PeerJournal(args.state_dir),
            fetcher_factory=_default_fetcher_factory(args.local_id, args.token, trust=trust),
        )
        asyncio.run(_run_daemon(daemon, args.state_dir, args.once))
    except (ValueError, JournalIntegrityError, FleetTrustError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0
