# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — retained rollback evidence
"""Compare retained rollback journals and bind their exact state to SHA-256."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from synapse_fleet.fleet_config import FleetConfig
from synapse_fleet.maintenance_report import MaintenanceFinding
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal
from synapse_fleet.sync_status import read_status


def _rollback_finding(config: FleetConfig, rollback_dir: Path) -> MaintenanceFinding:
    """Verify a separate retained rollback mirror has the same peer cursors."""
    try:
        if (
            rollback_dir == config.state_dir
            or rollback_dir.is_symlink()
            or (rollback_dir.exists() and os.path.samefile(rollback_dir, config.state_dir))
        ):
            return MaintenanceFinding("rollback", "blocked", "rollback_location_invalid")
        current = PeerJournal(config.state_dir, create=False)
        rollback = PeerJournal(rollback_dir, create=False)
        current_peers = set(current.peers())
        if current_peers != set(rollback.peers()):
            return MaintenanceFinding("rollback", "blocked", "rollback_peers_differ")
        for peer_id in current_peers:
            if current.cursor(peer_id) != rollback.cursor(peer_id):
                return MaintenanceFinding("rollback", "blocked", "rollback_cursor_differs")
            if current.read_events(peer_id, recover=False) != rollback.read_events(
                peer_id, recover=False
            ):
                return MaintenanceFinding("rollback", "blocked", "rollback_events_differ")
        if read_status(config.state_dir) != read_status(rollback_dir):
            return MaintenanceFinding("rollback", "blocked", "rollback_status_differs")
    except (JournalIntegrityError, OSError, ValueError):
        return MaintenanceFinding("rollback", "blocked", "rollback_unverifiable")
    return MaintenanceFinding("rollback", "ok", "rollback_mirror_verified")


def state_evidence_digest(state_dir: Path, peer_ids: tuple[str, ...]) -> str:
    """Bind the exact peer set, cursors, events and status to one digest."""
    journal = PeerJournal(state_dir, create=False)
    if set(journal.peers()) != set(peer_ids):
        raise JournalIntegrityError("retained peer set differs from configured peers")
    status = read_status(state_dir)
    if status is None:
        raise JournalIntegrityError("status is absent from retained state")
    digest = hashlib.sha256()
    digest.update(
        json.dumps({"status": status}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    digest.update(b"\n")
    for peer_id in sorted(peer_ids):
        cursor_record = {"peer_id": peer_id, "cursor": journal.cursor(peer_id)}
        digest.update(
            json.dumps(cursor_record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        digest.update(b"\n")
        for event in journal.read_events(peer_id, recover=False):
            encoded = {
                "peer_id": peer_id,
                "event": {
                    "seq": event.seq,
                    "ts": event.ts,
                    "kind": event.kind,
                    "payload": event.payload,
                },
            }
            digest.update(
                json.dumps(encoded, sort_keys=True, separators=(",", ":"), allow_nan=False).encode(
                    "utf-8"
                )
            )
            digest.update(b"\n")
    return digest.hexdigest()
