# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — observed coordination view and export CLI command
"""Operator ``observed`` CLI command for viewing and exporting mirrored state."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from synapse_fleet.observed_export import export_observed
from synapse_fleet.observed_view import build_observed_view, render_observed_view
from synapse_fleet.peer_journal import JournalIntegrityError


def run_observed_command(args: argparse.Namespace) -> int:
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

    Raises
    ------
    ValueError
        If only one of ``--export-file`` and ``--source-id`` is supplied.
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
