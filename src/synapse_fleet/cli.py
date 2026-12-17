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

from synapse_fleet.attachment_cli import run_attachment_command
from synapse_fleet.claim_forward_cli import run_forward_command
from synapse_fleet.doctor_cli import probe_configured_peers, run_doctor_command
from synapse_fleet.federation_cli import run_federation_command
from synapse_fleet.fleet_cli_parser import build_parser as _build_parser
from synapse_fleet.health_cli import run_health_command
from synapse_fleet.incident_cli import run_incident_command
from synapse_fleet.journal_cli import run_journal_command
from synapse_fleet.maintenance_cli import run_maintenance_command
from synapse_fleet.observed_cli import run_observed_command
from synapse_fleet.ops_cli import run_ops_command
from synapse_fleet.otel_cli import run_otel_command
from synapse_fleet.pools_cli import run_pools_command
from synapse_fleet.spend_cli import run_spend_command
from synapse_fleet.sync_cli_config import run_config_command
from synapse_fleet.sync_run_cli import run_sync_command
from synapse_fleet.sync_status_cli import run_sync_status


def main(argv: list[str] | None = None) -> int:
    """Run one fleet CLI action.

    Parameters
    ----------
    argv : list[str] | None, default=None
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
        return run_doctor_command(args)
    if args.command == "federation":
        return run_federation_command(args)
    if args.command == "incident":
        return run_incident_command(args)
    if args.command == "journal":
        return run_journal_command(args)
    if args.command == "health":
        return run_health_command(args)
    if args.command == "maintenance":
        return run_maintenance_command(args, live_probe=probe_configured_peers)
    if args.command == "spend":
        return run_spend_command(args)
    if args.command == "pools":
        return run_pools_command(args)
    if args.command == "observed":
        return run_observed_command(args)
    if args.command == "otel":
        return run_otel_command(args)
    if args.command == "attachment":
        return run_attachment_command(args)
    if args.command == "ops":
        return run_ops_command(args)
    if args.action == "status":
        return run_sync_status(args.state_dir, json_output=args.json)
    return run_sync_command(args)
