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


async def export_observed(
    state_dir: str | Path,
    output: str | Path,
    source_id: str,
    *,
    journal: PeerJournal | None = None,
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

    Raises
    ------
    ValueError
        If identity, destination or complete export exceeds the contract.
    OSError
        If the destination cannot be written.
    JournalIntegrityError
        If journal validation or atomic publication fails. Generation failures
        retain the prior export; a post-replace durability error may leave a
        complete new export, never a partially written JSON document.
    """
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", source_id):
        raise ValueError("invalid export source id")
    destination = Path(output).absolute()
    if destination.resolve().is_relative_to(Path(state_dir).resolve()):
        raise ValueError("export must be outside the Fleet state directory")
    if journal is not None:
        if Path(os.path.abspath(state_dir)) != Path(os.path.abspath(journal.state_dir)):
            raise ValueError("export journal does not match the configured state directory")
        with journal.writer_root() as state_descriptor:
            snapshot = read_status_at(state_descriptor)
            view = await build_observed_view_from_journal(journal, snapshot)
            journal.check_writer_attached()
            _publish_export(destination, source_id, view)
        return
    view = await build_observed_view(state_dir)
    _publish_export(destination, source_id, view)


def _publish_export(destination: Path, source_id: str, view: ObservedFleetView) -> None:
    """Validate and atomically write a complete advisory observation."""
    if len(view.peers) > 4096 or len(view.tasks) > 10000:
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
    if len(body) > MAX_EXPORT_BYTES:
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
