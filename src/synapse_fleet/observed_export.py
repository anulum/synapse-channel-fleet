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
import re
import time
from pathlib import Path

from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory
from synapse_fleet.observed_view import build_observed_view

MAX_EXPORT_BYTES = 4 * 1024 * 1024


async def export_observed(state_dir: str | Path, output: str | Path, source_id: str) -> None:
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
    view = await build_observed_view(state_dir)
    if len(view.peers) > 4096 or len(view.tasks) > 10000:
        raise ValueError("complete export exceeds row limit")
    body = json.dumps(
        {
            "version": 1,
            "source_id": source_id,
            "exported_at": time.time(),
            "advisory": True,
            "snapshot": view.to_dict(),
        },
        allow_nan=False,
        separators=(",", ":"),
    ).encode()
    if len(body) > MAX_EXPORT_BYTES:
        raise ValueError("complete export exceeds byte limit")
    ensure_owner_directory(destination.parent, label="Fleet export directory")
    atomic_replace_bytes(destination, body, label="Fleet observed export")
