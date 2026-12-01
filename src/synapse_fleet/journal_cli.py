# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — peer-journal verification and recovery CLI
"""Expose peer-journal maintenance and snapshot observation commands."""

from __future__ import annotations

import argparse
import json
import os
import sys

from synapse_fleet.authority_profile import run_authority_command
from synapse_fleet.journal_audit_receipt import verify_audit_equality
from synapse_fleet.journal_checkpoint import JournalCheckpoint, load_checkpoint_at
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_merkle import (
    configure_merkle_parser,
    run_merkle_command,
    run_source_merkle_command,
)
from synapse_fleet.journal_rebind import RebindReport, rebind_peer
from synapse_fleet.journal_recovery import JournalReport
from synapse_fleet.journal_retention import PruneReport, prune_before_checkpoint
from synapse_fleet.peer_identity import validate_peer_id
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.record_keeping_cli import (
    add_record_keeping_parsers,
    run_record_keeping_command,
)
from synapse_fleet.recovery_adapter import run_recovery_command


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

    rebind = actions.add_parser(
        "rebind-peer",
        help="archive one peer's mirror and clear it so it binds to its replaced journal",
    )
    rebind.add_argument("--state-dir", required=True, help="daemon state directory")
    rebind.add_argument("--peer", required=True, help="peer id whose journal was replaced")
    rebind.add_argument(
        "--archive-dir",
        required=True,
        help="new directory outside the state directory for the forensic copy",
    )
    rebind.add_argument(
        "--expected-instance",
        default=None,
        help="the bound journal instance named in the refusal (required when bound)",
    )
    rebind.add_argument("--reason", default="", help="operator note stored in the record")
    rebind.add_argument("--json", action="store_true", help="render the rebind JSON summary")

    checkpoint = actions.add_parser(
        "checkpoint",
        help="seal current suffixes and persist a verified observed-state checkpoint",
    )
    checkpoint.add_argument("--state-dir", required=True, help="daemon state directory")
    checkpoint.add_argument("--json", action="store_true", help="render checkpoint JSON summary")

    prune = actions.add_parser(
        "prune",
        help="explicitly remove only segments proven by the current checkpoint",
    )
    prune.add_argument("--state-dir", required=True, help="daemon state directory")
    prune.add_argument(
        "--before-checkpoint",
        action="store_true",
        required=True,
        help="confirm the checkpoint-bounded retention boundary",
    )
    prune.add_argument(
        "--peer",
        action="append",
        default=None,
        help="checkpointed peer to prune (repeatable; defaults to all)",
    )
    prune.add_argument("--json", action="store_true", help="render JSON retention reports")

    add_record_keeping_parsers(actions)

    authority = actions.add_parser(
        "authority",
        help="decide whether a snapshot epoch may still act for one operation",
    )
    authority.add_argument("--operation", required=True, help="written authority profile")
    authority.add_argument(
        "--snapshot-epoch",
        required=True,
        type=int,
        help="epoch inside the snapshot",
    )
    authority.add_argument(
        "--fence-epoch",
        required=True,
        type=int,
        help="epoch kept outside the snapshot",
    )
    authority.add_argument(
        "--partitioned",
        action="store_true",
        help="the deciding node is currently partitioned",
    )
    authority.add_argument("--offline", action="store_true", help="no network is available")
    authority.add_argument("--json", action="store_true", help="render the decision as JSON")

    recovery = actions.add_parser(
        "recovery",
        help="check whether a mutation already happened without repeating it",
    )
    recovery.add_argument(
        "--kind",
        required=True,
        dest="recovery_kind",
        choices=("deployment", "commit", "migration"),
        help="which adapter to read",
    )
    recovery.add_argument("--path", default="", help="deployment directory")
    recovery.add_argument("--repository", default="", help="git directory for a commit check")
    recovery.add_argument("--rev", default="", help="commit revision to look up")
    recovery.add_argument("--database", default="", help="sqlite file for a migration check")
    recovery.add_argument("--migration-id", default="", help="migration identifier")
    recovery.add_argument("--json", action="store_true", help="render the assessment as JSON")

    configure_merkle_parser(actions)

    equality = actions.add_parser(
        "audit-equality",
        help="verify source and peer-mirror signed Merkle receipts offline",
    )
    equality.add_argument("--source-receipt", required=True, help="signed source-hub receipt")
    equality.add_argument("--mirror-receipt", required=True, help="signed Fleet mirror receipt")
    equality.add_argument("--source-key", required=True, help="trusted source-hub public key")
    equality.add_argument("--mirror-key", required=True, help="trusted mirror-host public key")
    equality.add_argument("--json", action="store_true", help="render the equality verdict as JSON")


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


def _checkpoint_summary(checkpoint: JournalCheckpoint) -> dict[str, object]:
    """Return a bounded checkpoint summary without embedding the full fold."""
    return {
        "created_at": checkpoint.created_at,
        "anchor_count": len(checkpoint.anchors),
        "peers": {
            peer_id: {
                "cursor": peer.cursor,
                "event_count": peer.event_count,
                "sealed_last_seq": peer.sealed_last_seq,
            }
            for peer_id, peer in sorted(checkpoint.peers.items())
        },
    }


def _render_checkpoint(checkpoint: JournalCheckpoint, *, as_json: bool) -> None:
    """Render a stable JSON or concise text checkpoint summary."""
    summary = _checkpoint_summary(checkpoint)
    if as_json:
        print(json.dumps(summary, sort_keys=True))
        return
    print(
        f"checkpoint created_at={checkpoint.created_at:.6f} "
        f"peers={len(checkpoint.peers)} anchors={len(checkpoint.anchors)}"
    )
    for peer_id, peer in sorted(checkpoint.peers.items()):
        print(
            f"{peer_id}: cursor={peer.cursor} events={peer.event_count} "
            f"sealed_tail={peer.sealed_last_seq}"
        )


def _render_prune_reports(reports: list[PruneReport], *, as_json: bool) -> None:
    """Render deterministic JSON or one concise line per pruned peer."""
    if as_json:
        print(json.dumps([report.to_dict() for report in reports], sort_keys=True))
        return
    if not reports:
        print("no checkpoint-covered peer journals found")
        return
    for report in reports:
        print(report.render())


def _render_rebind(report: RebindReport, *, as_json: bool) -> None:
    """Render the rebind summary as stable JSON or one line."""
    if as_json:
        print(json.dumps(report.to_dict(), sort_keys=True))
        return
    print(report.render())


def _explicit_peer_ids(args: argparse.Namespace) -> list[str] | None:
    """Validate and normalize state-backed explicit peer selectors."""
    selected = getattr(args, "peer", None)
    if selected is None:
        return None
    peer_ids = selected if isinstance(selected, list) else [selected]
    seen: set[str] = set()
    for peer_id in peer_ids:
        validate_peer_id(peer_id)
        if peer_id in seen:
            raise ValueError(f"journal --peer contains duplicate id {peer_id!r}")
        seen.add(peer_id)
    return peer_ids


def _require_retained_peers(
    journal: PeerJournal, selected: list[str] | None, *, merkle: bool = False
) -> None:
    """Check explicit peer selections against the active writer generation."""
    if selected is None:
        return
    retained = set(journal.peers())
    missing = [peer_id for peer_id in selected if peer_id not in retained]
    if missing:
        if merkle:
            raise ValueError(f"peer {missing[0]!r} has no durable mirror")
        rendered = ", ".join(repr(peer_id) for peer_id in missing)
        raise ValueError(f"Fleet state has no retained peer: {rendered}")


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
        if args.journal_action in {"export", "retention", "verify-export"}:
            return run_record_keeping_command(args)

        if args.journal_action == "authority":
            return run_authority_command(args)

        if args.journal_action == "recovery":
            return run_recovery_command(args)

        if args.journal_action == "audit-equality":
            equality = verify_audit_equality(
                source_receipt_path=args.source_receipt,
                mirror_receipt_path=args.mirror_receipt,
                source_key_path=args.source_key,
                mirror_key_path=args.mirror_key,
            )
            if args.json:
                print(json.dumps(equality.to_dict(), sort_keys=True))
            else:
                print(equality.render())
            return 0

        if args.journal_action == "source-merkle":
            return run_source_merkle_command(args)

        selected_peer_ids = _explicit_peer_ids(args)
        if selected_peer_ids is not None and not os.path.lexists(args.state_dir):
            _require_retained_peers(
                PeerJournal(args.state_dir, create=False),
                selected_peer_ids,
                merkle=args.journal_action == "merkle",
            )
        journal = PeerJournal(args.state_dir)
        if args.journal_action == "verify":
            with journal.writer_lock("journal-verify"):
                _require_retained_peers(journal, selected_peer_ids)
                peer_ids = journal.peers() if selected_peer_ids is None else selected_peer_ids
                with journal.writer_root() as state_descriptor:
                    checkpoint = load_checkpoint_at(state_descriptor)
                reports = [journal.inspect(peer_id, checkpoint=checkpoint) for peer_id in peer_ids]
                if all(report.healthy for report in reports):
                    journal.verified_checkpoint()
            _render_reports(reports, as_json=args.json)
            return 0 if all(report.healthy for report in reports) else 1

        if args.journal_action == "checkpoint":
            with journal.writer_lock("journal-checkpoint"):
                checkpoint = journal.create_checkpoint()
            _render_checkpoint(checkpoint, as_json=args.json)
            return 0

        if args.journal_action == "prune":
            with journal.writer_lock("journal-prune"):
                _require_retained_peers(journal, selected_peer_ids)
                prune_reports = prune_before_checkpoint(journal, args.peer)
            _render_prune_reports(prune_reports, as_json=args.json)
            return 0

        if args.journal_action == "merkle":
            return run_merkle_command(args, journal)

        if args.journal_action == "rebind-peer":
            with journal.writer_lock("journal-rebind-peer"):
                rebind = rebind_peer(
                    journal,
                    args.peer,
                    archive_dir=args.archive_dir,
                    expected_instance=args.expected_instance,
                    reason=args.reason,
                )
            _render_rebind(rebind, as_json=args.json)
            return 0

        with journal.writer_lock("journal-repair"):
            _require_retained_peers(journal, selected_peer_ids)
            report = journal.repair_cursor(args.peer)
        _render_reports([report], as_json=args.json)
        return 0
    except (JournalIntegrityError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
