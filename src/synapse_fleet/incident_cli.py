# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — incident timeline command
"""Expose the read-only incident timeline on the fleet command line."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from synapse_fleet.incident_timeline import (
    build_incident_timeline,
    render_timeline,
    timeline_to_json,
)

_REFUSAL = "Incident timeline refused; check the journal and the sequence floor."


def run_incident_command(args: argparse.Namespace) -> int:
    """Print one incident timeline. Neither journal is modified.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``incident timeline`` arguments.

    Returns
    -------
    int
        Zero when the timeline is printed. Two when a journal, a row key or
        the sequence floor refuses the command.
    """
    try:
        report = build_incident_timeline(
            Path(args.journal),
            task=args.task,
            since=args.since,
            state_dir=None if args.state_dir is None else Path(args.state_dir),
            second_journal=None if args.second_journal is None else Path(args.second_journal),
            row_mac_key=None if args.row_mac_key is None else Path(args.row_mac_key),
            second_row_mac_key=(
                None if args.second_row_mac_key is None else Path(args.second_row_mac_key)
            ),
            peer_id=args.peer_id,
        )
    except (ValueError, OSError):
        print(_REFUSAL, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(timeline_to_json(report), indent=2, sort_keys=True, allow_nan=False))
    else:
        print(render_timeline(report))
    return 0


def add_incident_parser(
    commands: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register ``synapse-fleet incident timeline``.

    Parameters
    ----------
    commands : argparse._SubParsersAction
        Top-level fleet subparsers.
    """
    incident = commands.add_parser(
        "incident",
        help="read a timeline and a retry verdict from durable records",
    )
    actions = incident.add_subparsers(dest="incident_action", required=True)
    timeline = actions.add_parser(
        "timeline",
        help="print an ordered timeline and one verdict per task",
    )
    timeline.add_argument("journal", help="existing event-journal database")
    timeline.add_argument("--task", help="keep only this task id")
    timeline.add_argument(
        "--since",
        type=int,
        help="show events at this sequence and later; verdicts use every record",
    )
    timeline.add_argument(
        "--state-dir",
        help="peer-journal directory; required before a retry is called safe",
    )
    timeline.add_argument(
        "--peer-id",
        help=(
            "the hub's peer id in --state-dir; a Core hub's rows do not name their hub, "
            "so its freshness is read only for the peer named here"
        ),
    )
    timeline.add_argument("--json", action="store_true", help="emit the timeline as JSON")
    timeline.add_argument(
        "--second-journal",
        help=(
            "optional second event journal; a verdict stands only when both "
            "journals show the same tail and both were connected. The same "
            "path, a symlink, or a hard link is refused. A byte copy is a "
            "different file and does not prove a second host"
        ),
    )
    timeline.add_argument(
        "--row-mac-key",
        help=(
            "row-authentication key of the journal; defaults to the hub's own "
            "<journal>.rowmac.key when that file exists. No key is created"
        ),
    )
    timeline.add_argument(
        "--second-row-mac-key",
        help=(
            "row-authentication key of the second journal; defaults to its own "
            "<journal>.rowmac.key when that file exists"
        ),
    )
