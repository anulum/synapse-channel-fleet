# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — native durable counter status operations
"""Protect counter replacement with a real synchronous Windows byte-range lock."""

from __future__ import annotations

import contextlib
import ctypes
import errno
import os
import secrets

from synapse_fleet.journal_storage import _write_all
from synapse_fleet.nt_file_api import native_file_api
from synapse_fleet.nt_file_ops import open_leaf_at, remove_leaf_at, replace_leaf_at, stat_leaf_at
from synapse_fleet.nt_file_types import Overlapped
from synapse_fleet.safe_input_files import UnsafeInputFileError, read_owner_only_file_at


class NativeStatusCommitAmbiguousError(OSError):
    """Replacement completed but flushing its parent directory failed."""


def open_status_lock(directory: int, name: str, *, create: bool = True) -> int:
    """Open a protected lock leaf while permitting other byte-lock contenders.

    The handle denies delete sharing and does not request DELETE access.
    Thus another process can open the same file, but cannot replace it while
    any contender retains its verified descriptor.

    ``create=False`` opens an existing lock without changing missing state.
    """
    return open_leaf_at(
        directory, name, access="lock", disposition="open_or_create" if create else "open"
    )


def acquire_status_lock(
    descriptor: int, *, nonblocking: bool = False, exclusive: bool = True
) -> None:
    """Lock byte zero using the held synchronous NT file handle.

    Windows waits for the lock unless the caller explicitly requests an
    immediate refusal. Process death or handle close releases the lock.
    The zero-initialized OVERLAPPED record remains live throughout the call.
    Readers use shared locks; writers require exclusive locks on the same byte.
    """
    api = native_file_api()
    offset = Overlapped()
    api.check_boolean(
        api.function("kernel", "LockFileEx")(
            api.handle(descriptor),
            (2 if exclusive else 0) | int(nonblocking),
            0,
            1,
            0,
            ctypes.byref(offset),
        )
    )


def release_status_lock(descriptor: int) -> None:
    """Release the exact byte range acquired on the same kernel handle."""
    api = native_file_api()
    offset = Overlapped()
    api.check_boolean(
        api.function("kernel", "UnlockFileEx")(
            api.handle(descriptor), 0, 1, 0, ctypes.byref(offset)
        )
    )


def read_status_bytes(directory: int, name: str, *, max_bytes: int) -> bytes | None:
    """Read bounded stable owner-only status, distinguishing initial absence."""
    try:
        stat_leaf_at(directory, name)
    except FileNotFoundError:
        return None
    try:
        return read_owner_only_file_at(
            directory,
            name,
            label="claim-forward status",
            max_bytes=max_bytes,
            require_single_link=True,
        )
    except UnsafeInputFileError:
        raise OSError(
            errno.EPERM, "native claim-forward status custody or data is invalid"
        ) from None


def read_status_snapshot_bytes(
    directory: int, name: str, *, lock_name: str, max_bytes: int
) -> bytes | None:
    """Read status while preventing a cooperating writer from replacing it.

    The reader opens an existing sibling lock and holds a shared byte lock
    until the status descriptor has closed. It creates no file. If status
    exists without its required lock, custody is refused. A second lock open
    distinguishes that corruption from a writer's concurrent first commit.
    """
    try:
        descriptor = open_status_lock(directory, lock_name, create=False)
    except FileNotFoundError:
        try:
            stat_leaf_at(directory, name)
        except FileNotFoundError:
            return None
        try:
            descriptor = open_status_lock(directory, lock_name, create=False)
        except FileNotFoundError:
            raise OSError(errno.EPERM, "native status exists without its required lock") from None
    acquired = False
    try:
        acquire_status_lock(descriptor, exclusive=False)
        acquired = True
        return read_status_bytes(directory, name, max_bytes=max_bytes)
    finally:
        try:
            if acquired:
                release_status_lock(descriptor)
        finally:
            os.close(descriptor)


def replace_status_bytes(directory: int, name: str, data: bytes) -> None:
    """Commit data before rename and distinguish post-rename durability failure.

    Every mutation remains relative to the caller's retained directory. The
    temporary file has an owner/SYSTEM protected DACL at birth and its complete
    contents are flushed before replacement. Pre-commit failures remove only
    that unique task-owned temporary leaf.
    """
    temporary = f".{name}.{secrets.token_hex(16)}.tmp"
    created = False
    committed = False
    descriptor = -1
    try:
        descriptor = open_leaf_at(
            directory, temporary, access="write", disposition="create", exclusive=True
        )
        created = True
        _write_all(descriptor, data)
        os.fsync(descriptor)
        closing, descriptor = descriptor, -1
        os.close(closing)
        replace_leaf_at(directory, temporary, directory, name)
        committed = True
        try:
            os.fsync(directory)
        except OSError:
            raise NativeStatusCommitAmbiguousError(
                errno.EIO, "native status replacement directory durability is unconfirmed"
            ) from None
    finally:
        if descriptor >= 0:
            closing, descriptor = descriptor, -1
            with contextlib.suppress(OSError):
                os.close(closing)
        if created and not committed:
            with contextlib.suppress(FileNotFoundError):
                remove_leaf_at(directory, temporary)
