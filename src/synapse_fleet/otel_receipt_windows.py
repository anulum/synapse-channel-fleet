# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — native new-only OTel receipt publication
"""Publish owner-only receipts through retained Windows directory and file handles."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path

from synapse_fleet.journal_windows import open_directory, reopen_directory_for_write
from synapse_fleet.nt_file_api import native_file_api
from synapse_fleet.nt_file_ops import open_leaf_at, stat_leaf_at


def preflight_receipt(path: Path) -> None:
    """Prove a local no-reparse parent and an unoccupied literal receipt leaf."""
    parent = open_directory(path.parent, owner_only=False)
    try:
        try:
            stat_leaf_at(parent, path.name)
        except FileNotFoundError:
            return
        raise FileExistsError("receipt target already exists")
    finally:
        os.close(parent)


def write_receipt(path: Path, payload: bytes) -> None:
    """Create once with a protected owner DACL, flush and delete only our held file.

    The parent is retained across creation and flush. An unpublished failure
    marks the original exclusive file handle for deletion, without reopening
    its name or risking deletion of a replacement supplied by another writer.
    Existing parents retain their permissions and case-sensitivity settings.
    """
    parent = open_directory(path.parent, owner_only=False)
    writable_parent = -1
    descriptor = -1
    published = False
    try:
        writable_parent = reopen_directory_for_write(parent)
        descriptor = open_leaf_at(
            writable_parent, path.name, access="write", disposition="create", exclusive=True
        )
        remaining = memoryview(payload)
        while remaining:
            written = os.write(descriptor, remaining)
            if written <= 0:
                raise OSError("receipt write returned no progress")
            remaining = remaining[written:]
        os.fsync(descriptor)
        os.fsync(writable_parent)
        published = True
    finally:
        try:
            if descriptor >= 0:
                try:
                    if not published:
                        native_file_api().set_information(descriptor, ctypes.c_uint32(0x11), 64)
                finally:
                    os.close(descriptor)
        finally:
            if writable_parent >= 0:
                os.close(writable_parent)
            os.close(parent)
