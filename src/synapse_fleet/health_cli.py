# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — content-minimised health CLI command
"""Operator ``health`` CLI command over retained peer mirrors."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from synapse_fleet.fleet_config import FleetConfigError
from synapse_fleet.fleet_health import (
    DEFAULT_MAX_STATUS_AGE_SECONDS,
    FleetHealthError,
    build_configured_fleet_health,
    build_fleet_health,
    render_fleet_health,
)
from synapse_fleet.peer_journal import JournalIntegrityError


def run_health_command(args: argparse.Namespace) -> int:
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
