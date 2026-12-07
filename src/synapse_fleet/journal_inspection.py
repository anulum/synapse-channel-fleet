# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — per-peer journal health classification
"""Classify per-peer journal integrity, cursor state, and repairability."""

from __future__ import annotations

import os

from synapse_channel.federation_api.models import (
    StoredEvent,
)

from synapse_fleet.journal_checkpoint import JournalCheckpoint
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_directories import require_owner_subdirectory
from synapse_fleet.journal_recovery import JournalReport, enrich_journal_report
from synapse_fleet.journal_segments import read_segment_state_at
from synapse_fleet.journal_storage import read_cursor_at

__all__ = [
    "inspect_peer_at",
    "inspect_peer_in_root",
    "uninitialised_report",
]


def uninitialised_report(peer_id: str) -> JournalReport:
    """Return the healthy empty-mirror report for an uninitialised root."""
    return JournalReport(
        peer_id=peer_id,
        status="healthy",
        cursor=0,
        tail=0,
        event_count=0,
        repairable=False,
        detail="local mirror not initialised",
    )


def inspect_peer_at(
    state_descriptor: int,
    cursor_descriptor: int,
    peer_id: str,
    checkpoint: JournalCheckpoint | None = None,
) -> tuple[JournalReport, list[StoredEvent]]:
    """Return a report and events beneath one held state-root generation."""
    try:
        state = read_segment_state_at(state_descriptor, peer_id)
        events = list(state.events)
    except JournalIntegrityError as exc:
        try:
            cursor: int | None = read_cursor_at(
                cursor_descriptor,
                f"{peer_id}.cursor",
                peer_id,
            )
        except JournalIntegrityError:
            cursor = None
        return (
            JournalReport(
                peer_id=peer_id,
                status="corrupt",
                cursor=cursor,
                tail=None,
                event_count=None,
                repairable=False,
                detail=str(exc)[:300],
            ),
            [],
        )
    tail = state.tail
    proof = checkpoint.peers.get(peer_id) if checkpoint is not None else None
    try:
        cursor = read_cursor_at(
            cursor_descriptor,
            f"{peer_id}.cursor",
            peer_id,
        )
    except JournalIntegrityError as exc:
        return (
            enrich_journal_report(
                JournalReport(
                    peer_id=peer_id,
                    status="corrupt",
                    cursor=None,
                    tail=tail,
                    event_count=len(events),
                    repairable=False,
                    detail=str(exc)[:300],
                ),
                state,
                proof,
            ),
            events,
        )
    if cursor == tail:
        return (
            enrich_journal_report(
                JournalReport(
                    peer_id=peer_id,
                    status="healthy",
                    cursor=cursor,
                    tail=tail,
                    event_count=len(events),
                    repairable=False,
                    detail="cursor equals the strictly decoded journal tail",
                ),
                state,
                proof,
            ),
            events,
        )
    if cursor > tail:
        detail = (
            f"cursor {cursor} is ahead of verified journal tail {tail}; "
            "stop the daemon and run journal repair-cursor"
        )
        status = "cursor_ahead"
        repairable = True
    else:
        detail = (
            f"cursor {cursor} is behind verified journal tail {tail}; "
            "automatic forward repair is forbidden"
        )
        status = "cursor_behind"
        repairable = False
    return (
        enrich_journal_report(
            JournalReport(
                peer_id=peer_id,
                status=status,
                cursor=cursor,
                tail=tail,
                event_count=len(events),
                repairable=repairable,
                detail=detail,
            ),
            state,
            proof,
        ),
        events,
    )


def inspect_peer_in_root(
    root_descriptor: int,
    peer_id: str,
    checkpoint: JournalCheckpoint | None,
) -> tuple[JournalReport, list[StoredEvent]]:
    """Inspect one peer under a root descriptor owned by the caller."""
    cursor_descriptor = require_owner_subdirectory(
        root_descriptor,
        "cursor",
        label="peer-cursor directory",
    )
    try:
        return inspect_peer_at(
            root_descriptor,
            cursor_descriptor,
            peer_id,
            checkpoint,
        )
    finally:
        os.close(cursor_descriptor)
