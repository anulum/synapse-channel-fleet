# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — native kernel writer lease admission
"""Acquire a no-delete-shared root and one exclusive diagnostic lock handle."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path

from synapse_fleet.journal_windows import open_directory, open_subdirectory
from synapse_fleet.nt_file_ops import open_leaf_at


@dataclass(frozen=True, slots=True)
class NativeWriterDescriptors:
    """Transfer three owned descriptors to the daemon-lifetime lease."""

    parent: int
    root: int
    lock: int


def acquire_native_writer(root: Path, owner: str) -> NativeWriterDescriptors:
    """Acquire real kernel exclusion before replacing diagnostic metadata.

    ShareAccess zero rejects another writer, including one that tries to
    replace the lock leaf. Held directory handles deny rename/delete sharing.
    Process death closes all handles and releases ownership automatically.
    Caller closes all returned descriptors; failures close every local handle.
    """
    parent = -1
    directory = -1
    lock = -1
    transferred = False
    try:
        parent = open_directory(root.parent, owner_only=False)
        directory = open_subdirectory(parent, root.name)
        lock = open_leaf_at(
            directory,
            ".synapse-fleet.writer.lock",
            access="write",
            disposition="open_or_create",
            exclusive=True,
        )
        payload = json.dumps(
            {"owner": owner, "pid": os.getpid(), "acquired_at": time.time()},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        os.ftruncate(lock, 0)
        os.lseek(lock, 0, os.SEEK_SET)
        remaining = memoryview(payload)
        while remaining:
            written = os.write(lock, remaining)
            if written <= 0:
                raise OSError("native lock metadata write made no progress")
            remaining = remaining[written:]
        os.fsync(lock)
        os.fsync(directory)
        descriptors = NativeWriterDescriptors(parent, directory, lock)
        transferred = True
        return descriptors
    finally:
        if not transferred:
            for descriptor in (lock, directory, parent):
                if descriptor >= 0:
                    os.close(descriptor)
