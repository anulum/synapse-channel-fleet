# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the `ops` command: separate operational checks and their export
"""``synapse-fleet ops --config FILE``: every operational check on its own line.

Exit codes: 0 every check is ok, 1 a check failed or has no evidence (so a monitor
alerts on missing data too), 2 configuration or export failure. ``--export FILE
--source-id ID`` also writes the owner-only diagnostic document.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from synapse_fleet.fleet_config import FleetConfig, FleetConfigError, load_fleet_config
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.licence_gate import LicenceError, verify_licence
from synapse_fleet.ops_mirror import DEFAULT_WINDOW_SECONDS, with_mirror_checks
from synapse_fleet.ops_view import (
    DEFAULT_MAX_STATUS_AGE_SECONDS,
    NOT_APPLICABLE,
    OK,
    Check,
    OpsReport,
    build_ops_report,
    export_ops,
    render_ops,
)
from synapse_fleet.pool_live import live_reservation_checks

EXIT_OK = 0
EXIT_NOT_OK = 1
EXIT_ERROR = 2


def configure_ops_parser(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """Register ``ops``.

    Parameters
    ----------
    commands : argparse._SubParsersAction
        Top-level fleet subparsers.
    """
    ops = commands.add_parser(
        "ops",
        help="each operational check on its own (daemon, peers, participants, messages, tasks)",
    )
    ops.add_argument("--config", required=True, help="versioned Fleet configuration")
    ops.add_argument("--credentials-dir", default=None, help=argparse.SUPPRESS)
    ops.add_argument(
        "--max-status-age",
        type=float,
        default=DEFAULT_MAX_STATUS_AGE_SECONDS,
        metavar="SECONDS",
        help="age after which the snapshot or a peer's last pull is not current (default: 300)",
    )
    ops.add_argument(
        "--window",
        type=float,
        default=DEFAULT_WINDOW_SECONDS,
        metavar="SECONDS",
        help="mirror evidence that decides participant, message and task checks (default: 3600)",
    )
    ops.add_argument(
        "--live",
        action="store_true",
        help="also read each linked pool's balance from its owner (pool_links)",
    )
    ops.add_argument("--timeout", type=float, default=10.0, help="seconds per live read attempt")
    ops.add_argument("--attempts", type=int, default=2, help="transport attempts per live read")
    ops.add_argument("--json", action="store_true", help="print one JSON document")
    ops.add_argument("--export", help="also write the owner-only diagnostic document here")
    ops.add_argument("--source-id", help="stable label recorded in the export (with --export)")


def _versions() -> dict[str, str]:
    """Return the installed Fleet and Core versions, or ``unknown``."""
    found: dict[str, str] = {}
    for label, distribution in (("fleet", "synapse-channel-fleet"), ("core", "synapse-channel")):
        try:
            found[label] = version(distribution)
        except PackageNotFoundError:
            found[label] = "unknown"
    return found


def _reservations(args: argparse.Namespace, config: FleetConfig) -> list[Check]:
    """Return the reservation checks: read live with ``--live``, else not applicable."""
    if not args.live:
        return [Check("reservation_balance", NOT_APPLICABLE, "spend status", detail="use --live")]
    if isinstance(args.attempts, bool) or args.attempts < 1:
        raise ValueError("--attempts must be at least 1")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        raise ValueError("--timeout must be a positive number")
    verify_licence(
        config.licence_file, config.licence_trust_store, required_hubs=len(config.peers) + 1
    )
    return live_reservation_checks(config, timeout=args.timeout, attempts=args.attempts)


def run_ops_command(args: argparse.Namespace) -> int:
    """Run ``ops`` and return its exit code; see the module docstring."""
    try:
        if (args.export is None) != (args.source_id is None):
            raise ValueError("--export and --source-id are used together")
        config = load_fleet_config(args.config, credentials_directory=args.credentials_dir)
        report = with_mirror_checks(
            build_ops_report(config, max_status_age=args.max_status_age),
            config,
            window=args.window,
        )
        report = OpsReport(
            report.generated_at, report.local_id, (*report.checks, *_reservations(args, config))
        )
        if args.export is not None:
            export_ops(
                report,
                args.export,
                source_id=args.source_id,
                state_dir=Path(config.state_dir),
                versions=_versions(),
            )
    except (FleetConfigError, JournalIntegrityError, LicenceError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.json:
        print(json.dumps(report.to_dict(), sort_keys=True))
    else:
        sys.stdout.write(render_ops(report))
    return EXIT_OK if report.state == OK else EXIT_NOT_OK
