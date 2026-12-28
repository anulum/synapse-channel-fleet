# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — operator-facing maintenance preview
"""Render one nonmutating Fleet maintenance preview from real CLI inputs."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Callable, Coroutine
from typing import Any

from synapse_fleet.argparse_types import SubParsers
from synapse_fleet.doctor import DoctorReport
from synapse_fleet.fleet_config import FleetConfig, FleetConfigError, load_fleet_config
from synapse_fleet.maintenance_preflight import build_maintenance_preview
from synapse_fleet.maintenance_recovery import (
    MaintenanceBaselineError,
    RecoveryReport,
    verify_maintenance_recovery,
)
from synapse_fleet.maintenance_report import MaintenanceReport

LiveProbe = Callable[[FleetConfig], Coroutine[Any, Any, DoctorReport]]


def configure_maintenance_parser(
    commands: SubParsers,
) -> None:
    """Register the explicit read-only maintenance preview surface."""
    maintenance = commands.add_parser("maintenance", help="read-only maintenance diagnostics")
    actions = maintenance.add_subparsers(dest="maintenance_action", required=True)
    preview = actions.add_parser("preview", help="validate replacement before service stop")
    preview.add_argument("--config", required=True, help="current strict Fleet config")
    preview.add_argument("--replacement-config", required=True, help="proposed strict Fleet config")
    preview.add_argument("--rollback-state-dir", required=True, help="separate retained state copy")
    service = preview.add_mutually_exclusive_group(required=True)
    service.add_argument("--service-unit", help="systemd service unit to inspect")
    service.add_argument("--service-pid", type=int, help="exact supervised process id")
    tunnel = preview.add_mutually_exclusive_group()
    tunnel.add_argument("--tunnel-unit", help="systemd tunnel unit to inspect")
    tunnel.add_argument("--tunnel-pid", type=int, help="exact supervised tunnel process id")
    preview.add_argument(
        "--unit-scope",
        choices=("system", "user"),
        default="system",
        help="systemd manager that runs the named units (default: system)",
    )
    preview.add_argument(
        "--capped-until",
        type=float,
        default=None,
        metavar="UNIX_SECONDS",
        help="declared bounded-test stop time; inactive remains blocked",
    )
    preview.add_argument("--json", action="store_true", help="structured findings")
    verify = actions.add_parser("verify", help="verify authenticated recovery after change")
    verify.add_argument("--config", required=True, help="active strict Fleet config")
    verify.add_argument("--baseline", required=True, help="saved ready preview JSON")
    verify.add_argument("--rollback-state-dir", required=True, help="preserved rollback copy")
    verify_service = verify.add_mutually_exclusive_group(required=True)
    verify_service.add_argument("--service-unit", help="systemd service unit to inspect")
    verify_service.add_argument("--service-pid", type=int, help="exact supervised process id")
    verify_tunnel = verify.add_mutually_exclusive_group()
    verify_tunnel.add_argument("--tunnel-unit", help="systemd tunnel unit to inspect")
    verify_tunnel.add_argument("--tunnel-pid", type=int, help="exact supervised tunnel process id")
    verify.add_argument(
        "--unit-scope",
        choices=("system", "user"),
        default="system",
        help="systemd manager that runs the named units (default: system)",
    )
    verify.add_argument("--json", action="store_true", help="structured findings")


def run_maintenance_command(args: argparse.Namespace, *, live_probe: LiveProbe) -> int:
    """Run a read-only preview and return zero only for fully evidenced readiness."""
    try:
        config = load_fleet_config(args.config)
    except FleetConfigError:
        config = None
    diagnosis: DoctorReport | None = None
    if config is not None:
        try:
            diagnosis = asyncio.run(live_probe(config))
        except (OSError, ValueError, RuntimeError):
            diagnosis = None
    replacement_diagnosis: DoctorReport | None = None
    if args.maintenance_action == "preview" and config is not None:
        try:
            replacement_config = load_fleet_config(args.replacement_config)
            if (
                replacement_config.local_id == config.local_id
                and replacement_config.state_dir == config.state_dir
                and {peer.peer_id for peer in replacement_config.peers}
                == {peer.peer_id for peer in config.peers}
            ):
                replacement_diagnosis = asyncio.run(live_probe(replacement_config))
        except (FleetConfigError, OSError, ValueError, RuntimeError):
            replacement_diagnosis = None
    try:
        report: MaintenanceReport | RecoveryReport
        if args.maintenance_action == "preview":
            report = build_maintenance_preview(
                args.config,
                args.replacement_config,
                args.rollback_state_dir,
                report=diagnosis,
                replacement_report=replacement_diagnosis,
                service_pid=args.service_pid,
                service_unit=args.service_unit,
                tunnel_pid=args.tunnel_pid,
                tunnel_unit=args.tunnel_unit,
                unit_scope=args.unit_scope,
                capped_until=args.capped_until,
            )
        else:
            report = verify_maintenance_recovery(
                args.config,
                args.baseline,
                args.rollback_state_dir,
                report=diagnosis,
                service_pid=args.service_pid,
                service_unit=args.service_unit,
                tunnel_pid=args.tunnel_pid,
                tunnel_unit=args.tunnel_unit,
                unit_scope=args.unit_scope,
            )
    except (ValueError, MaintenanceBaselineError):
        print("error: invalid maintenance input", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.to_dict(), sort_keys=True))
    else:
        if isinstance(report, MaintenanceReport):
            print(
                f"maintenance preview: {'ready' if report.ready_for_operator else 'blocked'} "
                f"replacement={'valid' if report.replacement_valid else 'invalid'}"
            )
        else:
            print(f"maintenance verify: {'recovered' if report.recovered else 'blocked'}")
        for finding in report.findings:
            suffix = "" if finding.peer_id is None else f" peer={finding.peer_id}"
            print(f"  {finding.check}: {finding.state} ({finding.reason}){suffix}")
    if isinstance(report, MaintenanceReport):
        return 0 if report.ready_for_operator else 1
    return 0 if report.recovered else 1
