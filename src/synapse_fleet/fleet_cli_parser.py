# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — top-level operator argument parser
"""Compose Fleet command groups without coupling them to command execution."""

from __future__ import annotations

import argparse

from synapse_fleet.attachment_cli import configure_attachment_parser
from synapse_fleet.claim_forward_cli import configure_forward_parser
from synapse_fleet.doctor import DEFAULT_CLOCK_SKEW_WARN_SECONDS, DEFAULT_STATUS_AGE_WARN_SECONDS
from synapse_fleet.forward_backlog import DEFAULT_FORWARD_BACKLOG_WARN_SECONDS
from synapse_fleet.incident_cli import add_incident_parser
from synapse_fleet.journal_cli import configure_journal_parser
from synapse_fleet.maintenance_cli import configure_maintenance_parser
from synapse_fleet.ops_cli import configure_ops_parser
from synapse_fleet.otel_cli import configure_otel_parser
from synapse_fleet.spend_cli import configure_spend_parser
from synapse_fleet.sync_cli_config import configure_config_parser, configure_sync_config_parser
from synapse_fleet.sync_cli_scheduling import configure_sync_scheduling_parser


def parse_peer(value: str) -> tuple[str, str]:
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
        If the argument lacks either side of the ``=`` separator.
    """
    peer_id, separator, uri = value.partition("=")
    if not separator or not peer_id or not uri:
        raise argparse.ArgumentTypeError(f"expected PEER_ID=WS_URI, got {value!r}")
    return peer_id, uri


def build_parser() -> argparse.ArgumentParser:
    """Construct the complete top-level Fleet argument parser.

    Returns
    -------
    argparse.ArgumentParser
        Parser containing every operator command group.
    """
    parser = argparse.ArgumentParser(
        prog="synapse-fleet",
        description="SYNAPSE fleet fabric operations (commercial tier)",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    configure_config_parser(commands)
    configure_forward_parser(commands)
    configure_spend_parser(commands)
    configure_otel_parser(commands)
    configure_attachment_parser(commands)
    configure_ops_parser(commands)
    configure_maintenance_parser(commands)

    sync = commands.add_parser("sync", help="durable hub-to-hub synchronisation")
    actions = sync.add_subparsers(dest="action", required=True)

    run = actions.add_parser("run", help="run the sync daemon")
    configure_sync_config_parser(run)
    run.add_argument("--observed-export-file", help="optional atomic Studio export outside state")
    run.add_argument("--observed-source-id", help="stable label required for Studio export")
    run.add_argument(
        "--metrics-bind",
        default=None,
        metavar="HOST:PORT",
        help="optional read-only HTTP bind address serving /metrics, /health and /healthz",
    )
    run.add_argument("--state-dir", default=None, help="deprecated daemon state directory")
    run.add_argument("--local-id", default=None, help="deprecated identity presented to peers")
    run.add_argument(
        "--peer",
        action="append",
        default=None,
        type=parse_peer,
        metavar="PEER_ID=WS_URI",
        help="deprecated peer hub to follow (repeatable)",
    )
    run.add_argument(
        "--licence-file",
        default=None,
        help="deprecated path to an owner-only signed Fleet licence",
    )
    run.add_argument(
        "--licence-trust-store",
        default=None,
        help="deprecated path to licence-signing public keys",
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
        type=parse_peer,
        metavar="PEER_ID=WS_URI",
        help="peer hub to diagnose (repeatable)",
    )
    doctor.add_argument(
        "--config",
        default=None,
        help="versioned per-peer Fleet JSON supplying per-peer token_file credentials",
    )
    doctor.add_argument(
        "--credentials-dir",
        default=None,
        help=argparse.SUPPRESS,
    )
    doctor.add_argument(
        "--max-status-age",
        type=float,
        default=DEFAULT_STATUS_AGE_WARN_SECONDS,
        metavar="SECONDS",
        help="finite, nonnegative maximum daemon status age in seconds (default: 300)",
    )
    doctor.add_argument(
        "--max-clock-skew",
        type=float,
        default=DEFAULT_CLOCK_SKEW_WARN_SECONDS,
        metavar="SECONDS",
        help=(
            "finite, nonnegative absolute peer clock skew, in seconds, past which the doctor warns"
        ),
    )
    doctor.add_argument(
        "--max-forward-backlog-age",
        type=float,
        default=DEFAULT_FORWARD_BACKLOG_WARN_SECONDS,
        metavar="SECONDS",
        help=(
            "finite, nonnegative age of a peer hub's oldest unanswered cross-hub forward, "
            "in seconds, past which the doctor warns (peers with a --config health probe)"
        ),
    )
    doctor.add_argument(
        "--federation-store",
        default=None,
        help="federation store file; must be paired with --trust-config",
    )
    doctor.add_argument(
        "--trust-config",
        default=None,
        help=(
            "operator trust config; must be paired with --federation-store; pinned peers "
            "are probed through their pinned certificate"
        ),
    )
    doctor.add_argument("--json", action="store_true", help="raw JSON output")

    health = commands.add_parser(
        "health",
        help="content-minimized health over retained peer mirrors (offline)",
    )
    health_source = health.add_mutually_exclusive_group(required=True)
    health_source.add_argument("--state-dir", help="daemon state directory (semantic-only)")
    health_source.add_argument(
        "--config", help="strict Fleet config for expected-peer operational readiness"
    )
    health.add_argument(
        "--credentials-dir",
        default=None,
        help="configured readiness only; requires --config",
    )
    health.add_argument(
        "--max-status-age",
        type=float,
        default=None,
        metavar="SECONDS",
        help=(
            "configured readiness only; requires --config; status snapshot age beyond "
            "which readiness is red (default: 300)"
        ),
    )
    health.add_argument("--json", action="store_true", help="raw counts-only JSON output")

    observed = commands.add_parser(
        "observed", help="render peers' coordination state from the local mirror (advisory)"
    )
    observed.add_argument("--state-dir", required=True, help="daemon state directory")
    observed.add_argument("--json", action="store_true", help="raw JSON output")
    observed.add_argument("--export-file", help="atomic Studio export outside the state directory")
    observed.add_argument("--source-id", help="stable label required with --export-file")

    pools = commands.add_parser(
        "pools",
        help="rank peer hubs' advertised compute pools from the local mirror (advisory)",
    )
    pools.add_argument("--state-dir", required=True, help="daemon state directory")
    pools.add_argument("--project", help="only pools whose owner lists this project")
    pools.add_argument("--capability", help="only pools offering this capability")
    pools.add_argument("--resource-kind", help="only pools of this resource kind")
    pools.add_argument("--unit", help="only pools accounted in this unit")
    pools.add_argument(
        "--max-age",
        type=float,
        default=86_400.0,
        help="seconds after which an advertisement is stale (default: 86400)",
    )
    pools.add_argument("--json", action="store_true", help="raw JSON output")
    pools.add_argument(
        "--live",
        action="store_true",
        help="add each linked pool's live headroom from its owner (needs --config pool_links)",
    )
    pools.add_argument("--config", help="versioned Fleet configuration (with --live)")
    pools.add_argument("--credentials-dir", default=None, help=argparse.SUPPRESS)
    pools.add_argument("--timeout", type=float, default=10.0, help="seconds per live read attempt")
    pools.add_argument("--attempts", type=int, default=2, help="transport attempts per live read")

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

    journal = commands.add_parser(
        "journal",
        help="verify, export, observe retention, checkpoint, prune, or repair",
    )
    configure_journal_parser(journal)
    add_incident_parser(commands)
    return parser
