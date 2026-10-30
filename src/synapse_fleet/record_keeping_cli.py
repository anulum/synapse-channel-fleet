# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — snapshot observation commands
"""Expose snapshot export and calendar retention on an existing event journal.

These commands read one database file. They do not prune peer-journal
segments, create keys, or write the selected snapshot.
"""

from __future__ import annotations

import argparse
import json
import sys
import time

from synapse_fleet.record_keeping import build_export, export_to_json, render_human
from synapse_fleet.record_keeping_source import DEFAULT_MAX_EVENTS, DEFAULT_MAX_PAYLOAD_BYTES
from synapse_fleet.record_retention import assess_retention, render_retention, retention_to_json

_REFUSAL = "Record observation refused; check the journal, keys, clock and export budgets."


def run_record_keeping_command(args: argparse.Namespace) -> int:
    """Export one snapshot or observe its six-calendar-month anniversary.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``journal export`` or ``journal retention`` arguments.

    Returns
    -------
    int
        Zero when the observation is printed. Two when the journal, a key,
        the clock, or a budget refuses the observation.
    """
    try:
        export = build_export(
            args.db,
            through_seq=args.through_seq,
            key_file=args.db_key_file,
            row_mac_key_file=args.row_mac_key_file,
            max_events=args.max_events,
            max_payload_bytes=args.max_payload_bytes,
        )
        if args.journal_action == "retention":
            clock = args.as_of
            now = time.time() if clock is None else float(clock)
            posture = assess_retention(export, now=now)
            data, human = retention_to_json(posture), render_retention(posture)
        else:
            data, human = export_to_json(export), render_human(export)
        print(json.dumps(data, indent=2, sort_keys=True, allow_nan=False) if args.json else human)
        return 0
    except (ValueError, OSError, RuntimeError, RecursionError):
        print(_REFUSAL, file=sys.stderr)
        return 2


def add_record_keeping_parsers(
    actions: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register snapshot export and calendar-retention observation.

    Parameters
    ----------
    actions : argparse._SubParsersAction
        Journal subparsers. Neither verb prunes peer segments.
    """
    export = actions.add_parser(
        "export",
        help="commit one existing snapshot and print payload-free metadata",
    )
    retention = actions.add_parser(
        "retention",
        help="observe the oldest event's six-calendar-month anniversary",
    )
    for parser in (export, retention):
        parser.add_argument("db", help="existing SQLite or SQLCipher event journal")
        parser.add_argument("--db-key-file", help="existing owner-only SQLCipher key")
        parser.add_argument("--row-mac-key-file", help="existing trusted enrolled row MAC key")
        parser.add_argument(
            "--through-seq",
            type=int,
            help="inclusive ceiling; zero selects an empty prefix",
        )
        parser.add_argument(
            "--max-events",
            type=int,
            default=DEFAULT_MAX_EVENTS,
            help="event budget; exhaustion refuses the whole result",
        )
        parser.add_argument(
            "--max-payload-bytes",
            type=int,
            default=DEFAULT_MAX_PAYLOAD_BYTES,
            help="total encoded-payload byte budget; exhaustion refuses",
        )
        parser.add_argument("--json", action="store_true", help="emit the observation as JSON")
    retention.add_argument(
        "--as-of",
        type=float,
        help="reference Unix clock; the default is the current wall time",
    )
