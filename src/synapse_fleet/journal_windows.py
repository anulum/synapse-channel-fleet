# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — native owned journal-directory traversal
"""Retain NT directory descriptors across no-follow traversal and creation."""

from __future__ import annotations

import ctypes
import errno
import os
from pathlib import Path

from synapse_fleet.nt_file_api import native_file_api
from synapse_fleet.nt_file_ops import (
    attributes_at_descriptor,
    directory_view,
    open_leaf_at,
    require_case_sensitive_directory,
)
from synapse_fleet.nt_file_security import assert_owner_only_descriptor


def open_directory(path: Path, *, create: bool = False, owner_only: bool = True) -> int:
    """Traverse every component from a local drive anchor using held NT handles.

    Ancestors need traversal access only. The final owner directory is opened
    for write and flush. Newly created components receive a protected DACL in
    the creation syscall; both child and parent are flushed before proceeding.
    UNC/device paths are refused because this backend's custody and local
    durability profile has only been qualified on a local filesystem.
    Existing owned directories require case sensitivity. ``create=False``
    verifies that attribute without configuring it.

    Parameters
    ----------
    path : Path
        The local directory to open.
    create : bool, default=False
        Create missing components instead of refusing them.
    owner_only : bool, default=True
        Open the final directory for write and require it to be owner-only and
        case sensitive.

    Returns
    -------
    int
        A descriptor that holds the final directory open.

    Raises
    ------
    OSError
        If a component is a reparse object, an owned directory is unsafe, or
        the requested namespace or kernel operation cannot be established.
    FileNotFoundError
        If a component is missing and ``create`` is false.
    """
    absolute = Path(os.path.abspath(path))
    components = absolute.parts[1:]
    if not components or len(absolute.anchor) != 3 or absolute.anchor[1:] != ":\\":
        raise OSError(errno.ENOTSUP, "journal state requires a local drive directory")
    api = native_file_api()
    handle = api.function("kernel", "CreateFileW")(
        absolute.anchor,
        0x80000000,
        3,
        None,
        3,
        0x02200000,
        None,
    )
    # ctypes returns NULL as None; a failed open is NULL or INVALID_HANDLE_VALUE.
    value = int(handle or 0)
    api.check_boolean(value not in (0, ctypes.c_void_p(-1).value))
    descriptor = api.take_handle(value, writable=False)
    try:
        attributes_at_descriptor(descriptor)
        for index, component in enumerate(components):
            final = index == len(components) - 1
            child = -1
            created = False
            try:
                try:
                    child = open_leaf_at(
                        descriptor,
                        component,
                        kind="directory",
                        access="write" if final and owner_only else "read",
                        owner_only=final and owner_only,
                    )
                except FileNotFoundError:
                    if not create:
                        raise
                    # Reopen the held parent's own identity for mutation and
                    # flush without re-resolving its absolute path.
                    writable_parent = reopen_directory_for_write(descriptor)
                    try:
                        child = open_leaf_at(
                            writable_parent,
                            component,
                            kind="directory",
                            access="write",
                            disposition="open_or_create",
                        )
                        created = True
                        os.fsync(child)
                        os.fsync(writable_parent)
                    finally:
                        os.close(writable_parent)
                if final and owner_only:
                    require_case_sensitive_directory(child, configure=create)
                elif created:
                    assert_owner_only_descriptor(child)
            except BaseException:
                if child >= 0:
                    os.close(child)
                raise
            previous, descriptor = descriptor, child
            os.close(previous)
        result = descriptor
        descriptor = -1
        return result
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def reopen_directory_for_write(descriptor: int) -> int:
    """Open a fresh writable view of the same pinned directory object."""
    return directory_view(descriptor, writable=True)


def open_subdirectory(parent: int, name: str, *, create: bool = False) -> int:
    """Open an owned case-sensitive child without another absolute traversal."""
    descriptor = open_leaf_at(
        parent,
        name,
        kind="directory",
        access="write",
        disposition="open_or_create" if create else "open",
    )
    try:
        require_case_sensitive_directory(descriptor, configure=create)
        if create:
            os.fsync(descriptor)
            os.fsync(parent)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise
