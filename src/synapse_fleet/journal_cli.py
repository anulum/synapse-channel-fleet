# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — peer-journal verification and recovery CLI
"""Expose read verification and cursor-back-to-tail repair without journal edits."""

from __future__ import annotations

import argparse
import json
import sys

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_recovery import JournalReport
from synapse_fleet.peer_journal import PeerJournal


def configure_journal_parser(parser: argparse.ArgumentParser) -> None:
    """Configure the journal maintenance command group.

    Parameters
    ----------
    parser : argparse.ArgumentParser
        Root journal command parser created by the Fleet CLI.
    """
    actions = parser.add_subparsers(dest="journal_action", required=True)

    verify = actions.add_parser("verify", help="verify strict journals and cursor agreement")
    verify.add_argument("--state-dir", required=True, help="daemon state directory")
    verify.add_argument(
        "--peer",
        action="append",
        default=None,
        help="peer id to verify (repeatable; defaults to every durable peer)",
    )
    verify.add_argument("--json", action="store_true", help="render JSON reports")

    repair = actions.add_parser(
        "repair-cursor",
        help="move an ahead cursor back to its strictly verified journal tail",
    )
    repair.add_argument("--state-dir", required=True, help="daemon state directory")
    repair.add_argument("--peer", required=True, help="peer id to repair")
    repair.add_argument("--json", action="store_true", help="render the post-repair JSON report")


def _render_reports(reports: list[JournalReport], *, as_json: bool) -> None:
    """Render stable JSON or one concise line per peer."""
    if as_json:
        print(json.dumps([report.to_dict() for report in reports], sort_keys=True))
        return
    if not reports:
        print("no peer journals found")
        return
    for report in reports:
        print(report.render())


def run_journal_command(args: argparse.Namespace) -> int:
    """Run one journal verification or repair action.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed journal command arguments.

    Returns
    -------
    int
        Zero for healthy verification or successful repair; one for lock,
        integrity, or refused-repair failures.
    """
    try:
        journal = PeerJournal(args.state_dir)
        if args.journal_action == "verify":
            peer_ids = journal.peers() if args.peer is None else args.peer
            with journal.writer_lock("journal-verify"):
                reports = [journal.inspect(peer_id) for peer_id in peer_ids]
            _render_reports(reports, as_json=args.json)
            return 0 if all(report.healthy for report in reports) else 1

        with journal.writer_lock("journal-repair"):
            report = journal.repair_cursor(args.peer)
        _render_reports([report], as_json=args.json)
        return 0
    except (JournalIntegrityError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
