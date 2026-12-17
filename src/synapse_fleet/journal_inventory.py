# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — bounded retained peer-journal inventory
"""Enumerate retained peers beneath one held owner state root."""

from __future__ import annotations

import os
import stat

from synapse_fleet.journal_atomic import open_owner_subdirectory_nofollow
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_directories import require_owner_subdirectory
from synapse_fleet.journal_filesystem import names_at, stat_at
from synapse_fleet.peer_identity import validate_peer_id

MAX_JOURNAL_DIRECTORY_ENTRIES = 4_097
"""Largest bounded peer directory, including the journal segment root."""

__all__ = [
    "MAX_JOURNAL_DIRECTORY_ENTRIES",
    "bounded_directory_names",
    "peer_leaf_names",
    "retained_peers_at",
]


def bounded_directory_names(directory_descriptor: int, *, label: str) -> list[str]:
    """Enumerate one held directory without admitting an unbounded entry set."""
    names: list[str] = []
    try:
        for name in names_at(directory_descriptor):
            names.append(name)
            if len(names) > MAX_JOURNAL_DIRECTORY_ENTRIES:
                raise JournalIntegrityError(
                    f"{label} exceeds the {MAX_JOURNAL_DIRECTORY_ENTRIES}-entry safety bound"
                )
    except JournalIntegrityError:
        raise
    except OSError:
        raise JournalIntegrityError(f"{label} is unreadable") from None
    return names


def peer_leaf_names(
    directory_descriptor: int,
    *,
    suffix: str,
    label: str,
) -> set[str]:
    """Return peer ids from regular matching leaves beneath a held directory."""
    peers: set[str] = set()
    for name in bounded_directory_names(directory_descriptor, label=label):
        if not name.endswith(suffix):
            continue
        peer_id = name[: -len(suffix)]
        validate_peer_id(peer_id)
        try:
            metadata = stat_at(directory_descriptor, name)
        except OSError:
            raise JournalIntegrityError(f"{label} entry {name!r} is unreadable") from None
        if not stat.S_ISREG(metadata.st_mode):
            raise JournalIntegrityError(f"{label} contains unexpected entry {name!r}")
        peers.add(peer_id)
    return peers


def retained_peers_at(state_descriptor: int) -> list[str]:
    """Return every peer beneath one held owner state root.

    Parameters
    ----------
    state_descriptor : int
        A descriptor that holds the owner state root open.

    Returns
    -------
    list[str]
        Peer identifiers represented by either durable surface.

    Raises
    ------
    JournalIntegrityError
        If the segment root holds an unexpected or unreadable entry.
    """
    journal_descriptor = -1
    cursor_descriptor = -1
    segment_root_descriptor = -1
    try:
        opened_journal = open_owner_subdirectory_nofollow(
            state_descriptor,
            "journal",
            label="peer-journal directory",
            missing_ok=True,
        )
        if opened_journal is not None:
            journal_descriptor = opened_journal
            opened_segment_root = open_owner_subdirectory_nofollow(
                journal_descriptor,
                "segments",
                label="journal segment root",
                missing_ok=True,
            )
            if opened_segment_root is not None:
                segment_root_descriptor = opened_segment_root
        opened_cursor = open_owner_subdirectory_nofollow(
            state_descriptor,
            "cursor",
            label="peer-cursor directory",
            missing_ok=True,
        )
        if opened_cursor is not None:
            cursor_descriptor = opened_cursor
        journal_peers = (
            peer_leaf_names(
                journal_descriptor,
                suffix=".jsonl",
                label="peer-journal directory",
            )
            if journal_descriptor >= 0
            else set()
        )
        cursor_peers = (
            peer_leaf_names(
                cursor_descriptor,
                suffix=".cursor",
                label="peer-cursor directory",
            )
            if cursor_descriptor >= 0
            else set()
        )
        segment_peers: set[str] = set()
        if segment_root_descriptor >= 0:
            for name in bounded_directory_names(
                segment_root_descriptor,
                label="journal segment root",
            ):
                validate_peer_id(name)
                try:
                    metadata = stat_at(segment_root_descriptor, name)
                except OSError:
                    raise JournalIntegrityError(
                        f"journal segment root entry {name!r} is unreadable"
                    ) from None
                if not stat.S_ISDIR(metadata.st_mode):
                    raise JournalIntegrityError(
                        f"journal segment root contains unexpected entry {name!r}"
                    )
                segment_descriptor = require_owner_subdirectory(
                    segment_root_descriptor,
                    name,
                    label=f"segment directory for {name!r}",
                )
                os.close(segment_descriptor)
                segment_peers.add(name)
        return sorted(journal_peers | cursor_peers | segment_peers)
    finally:
        if segment_root_descriptor >= 0:
            os.close(segment_root_descriptor)
        if cursor_descriptor >= 0:
            os.close(cursor_descriptor)
        if journal_descriptor >= 0:
            os.close(journal_descriptor)
