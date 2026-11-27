# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — versioned Studio mirror export
"""Write an explicitly requested, advisory snapshot for a separate Core process."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from synapse_fleet.journal_atomic import (
    atomic_replace_bytes_at,
    ensure_owner_directory,
    open_owner_directory_nofollow,
)
from synapse_fleet.observed_view import (
    ObservedFleetView,
    build_observed_view,
    build_observed_view_from_journal,
)
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_status import read_status_at

MAX_EXPORT_BYTES = 4 * 1024 * 1024
"""Default maximum encoded byte length of one advisory observed export."""

MAX_EXPORT_PEERS = 4096
"""Default maximum peer rows included in one advisory observed export."""

MAX_EXPORT_TASKS = 10000
"""Default maximum task rows included in one advisory observed export."""


def _validate_positive_bound(value: int, *, label: str) -> int:
    """Validate that a caller-supplied export limit is a positive integer."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{label} must be a positive integer")
    return value


def validate_observed_export_target(
    state_dir: str | Path,
    output: str | Path,
    source_id: str,
) -> Path:
    """Validate export source identity and ensure destination lies outside ``state_dir``.

    Parameters
    ----------
    state_dir : str or pathlib.Path
        Fleet journal and status directory.
    output : str or pathlib.Path
        Target path for the advisory export file.
    source_id : str
        Stable operator label, one to 64 ASCII letters, digits, dots or dashes.

    Returns
    -------
    pathlib.Path
        Absolute destination path verified outside ``state_dir``.

    Raises
    ------
    ValueError
        If ``source_id`` is invalid or ``output`` resolves inside ``state_dir``.
    """
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", source_id):
        raise ValueError("invalid export source id")
    destination = Path(output).absolute()
    if destination.resolve().is_relative_to(Path(state_dir).resolve()):
        raise ValueError("export must be outside the Fleet state directory")
    return destination


async def export_observed(
    state_dir: str | Path,
    output: str | Path,
    source_id: str,
    *,
    journal: PeerJournal | None = None,
    max_export_bytes: int = MAX_EXPORT_BYTES,
    max_export_tasks: int = MAX_EXPORT_TASKS,
    max_export_peers: int = MAX_EXPORT_PEERS,
) -> None:
    """Atomically export a complete version-one mirror observation.

    Parameters
    ----------
    state_dir : str or pathlib.Path
        Existing Fleet journal and status directory.
    output : str or pathlib.Path
        Owner-only export file outside the journal state tree.
    source_id : str
        Stable operator label, one to 64 ASCII letters, digits, dots or dashes.
    journal : PeerJournal or None, optional
        Already-leased writer journal when invoked by ``SyncDaemon``.
    max_export_bytes : int, optional
        Reviewed upper bound on encoded JSON export size in bytes.
    max_export_tasks : int, optional
        Reviewed upper bound on task rows emitted in one complete export.
    max_export_peers : int, optional
        Reviewed upper bound on peer rows emitted in one complete export.

    Raises
    ------
    ValueError
        If identity, destination, bounds, or complete export exceed the contract.
    OSError
        If the destination cannot be written.
    JournalIntegrityError
        If journal validation or atomic publication fails. Generation failures
        retain the prior export; a post-replace durability error may leave a
        complete new export, never a partially written JSON document.
    """
    destination = validate_observed_export_target(state_dir, output, source_id)
    byte_limit = _validate_positive_bound(max_export_bytes, label="max_export_bytes")
    task_limit = _validate_positive_bound(max_export_tasks, label="max_export_tasks")
    peer_limit = _validate_positive_bound(max_export_peers, label="max_export_peers")
    if journal is not None:
        if Path(os.path.abspath(state_dir)) != Path(os.path.abspath(journal.state_dir)):
            raise ValueError("export journal does not match the configured state directory")
        with journal.writer_root() as state_descriptor:
            snapshot = read_status_at(state_descriptor)
            view = await build_observed_view_from_journal(journal, snapshot)
            journal.check_writer_attached()
            _publish_export(
                destination,
                source_id,
                view,
                max_export_bytes=byte_limit,
                max_export_tasks=task_limit,
                max_export_peers=peer_limit,
            )
        return
    view = await build_observed_view(state_dir)
    _publish_export(
        destination,
        source_id,
        view,
        max_export_bytes=byte_limit,
        max_export_tasks=task_limit,
        max_export_peers=peer_limit,
    )


def _publish_export(
    destination: Path,
    source_id: str,
    view: ObservedFleetView,
    *,
    max_export_bytes: int = MAX_EXPORT_BYTES,
    max_export_tasks: int = MAX_EXPORT_TASKS,
    max_export_peers: int = MAX_EXPORT_PEERS,
) -> None:
    """Validate and atomically write a complete advisory observation."""
    if len(view.peers) > max_export_peers or len(view.tasks) > max_export_tasks:
        raise ValueError("complete export exceeds row limit")
    document: dict[str, object] = {
        "version": 1,
        "source_id": source_id,
        "exported_at": time.time(),
        "advisory": True,
        "snapshot": view.to_dict(),
    }
    if view.writer_generation is not None:
        device, inode, marker = view.writer_generation
        document["writer_generation"] = {
            "version": 1,
            "device": device,
            "inode": inode,
            "marker": marker,
        }
    body = json.dumps(document, allow_nan=False, separators=(",", ":")).encode()
    if len(body) > max_export_bytes:
        raise ValueError("complete export exceeds byte limit")
    ensure_owner_directory(destination.parent, label="Fleet export directory")
    directory_descriptor = open_owner_directory_nofollow(
        destination.parent, label="Fleet export directory"
    )
    if directory_descriptor is None:  # pragma: no cover - missing_ok is false
        raise AssertionError("required Fleet export directory was not opened")
    try:
        atomic_replace_bytes_at(
            directory_descriptor, destination.name, body, label="Fleet observed export"
        )
    finally:
        os.close(directory_descriptor)
