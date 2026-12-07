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
from typing import cast

from synapse_channel.federation_api.records import (
    DEFAULT_MAX_EVENTS,
    DEFAULT_MAX_PAYLOAD_BYTES,
    assess_retention,
    build_export,
    export_to_json,
    render_human,
    render_retention,
    retention_to_json,
)

from synapse_fleet.record_keeping_signing import (
    DEFAULT_FRAMEWORK,
    SUPPORTED_FRAMEWORKS,
    read_record_keeping_export_file,
    sign_record_keeping_export,
    validate_framework,
    verify_record_keeping_export,
)

_REFUSAL = "Record observation refused; check the journal, keys, clock and export budgets."


def run_record_keeping_command(args: argparse.Namespace) -> int:
    """Export one snapshot, verify a signed export, or observe calendar retention.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``journal export``, ``journal retention``, or
        ``journal verify-export`` arguments.

    Returns
    -------
    int
        Zero when the observation or verification succeeds. Two when the
        journal, a key, a signature, the clock, or a budget refuses it.
    """
    try:
        if args.journal_action == "verify-export":
            document = read_record_keeping_export_file(args.export_file)
            result = verify_record_keeping_export(
                document,
                verification_key_path=args.verification_key,
            )
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
            else:
                print(
                    "Verified record-keeping export: "
                    f"framework={result['framework']} key_id={result['key_id']} "
                    f"bundle_sha256={result['bundle_sha256']} "
                    f"merkle_root={result['merkle_root']}"
                )
            return 0

        framework = validate_framework(getattr(args, "framework", DEFAULT_FRAMEWORK))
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
            data = {**retention_to_json(posture), "framework": framework}
            human = f"Framework: {framework}\n{render_retention(posture)}"
        else:
            data = {**export_to_json(export), "framework": framework}
            human = f"Framework: {framework}\n{render_human(export)}"
            signing_key = getattr(args, "signing_key", None)
            if signing_key:
                data = sign_record_keeping_export(data, signing_key_path=signing_key)
                verification = cast("dict[str, object]", data["verification"])
                bundle_sig = cast("dict[str, object]", verification["bundle_signature"])
                human = (
                    f"{human}\n"
                    f"Signed witness: ed25519 key_id={bundle_sig['key_id']} "
                    f"bundle_sha256={verification['bundle_sha256']}"
                )
        print(json.dumps(data, indent=2, sort_keys=True, allow_nan=False) if args.json else human)
        return 0
    except (ValueError, OSError, RuntimeError, RecursionError):
        print(_REFUSAL, file=sys.stderr)
        return 2


def add_record_keeping_parsers(
    actions: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register snapshot export, signed-export verification, and retention observation.

    Parameters
    ----------
    actions : argparse._SubParsersAction
        Journal subparsers. None of these verbs prune peer segments.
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
            "--framework",
            choices=SUPPORTED_FRAMEWORKS,
            default=DEFAULT_FRAMEWORK,
            help="record-keeping compliance framework profile (default: eu-ai-act)",
        )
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
    export.add_argument(
        "--signing-key",
        default=None,
        metavar="FILE",
        help="existing owner-only Ed25519 key from `synapse merkle keygen` to bind the export",
    )
    retention.add_argument(
        "--as-of",
        type=float,
        help="reference Unix clock; the default is the current wall time",
    )

    verify_export = actions.add_parser(
        "verify-export",
        help="verify an Ed25519-signed record-keeping export bundle offline",
    )
    verify_export.add_argument("export_file", help="signed record-keeping export JSON file")
    verify_export.add_argument(
        "--verification-key",
        required=True,
        metavar="FILE",
        help="trusted .pub key written by `synapse merkle keygen`",
    )
    verify_export.add_argument("--json", action="store_true", help="emit verification as JSON")
