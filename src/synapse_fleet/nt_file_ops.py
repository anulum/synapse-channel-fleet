# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — descriptor-relative NT filesystem operations
"""Open and mutate NT objects beneath held directories without path fallbacks."""

from __future__ import annotations

import ctypes
import errno
import os
import stat
import struct
import time
from collections.abc import Iterator
from typing import Literal

from synapse_fleet.nt_file_api import native_file_api
from synapse_fleet.nt_file_security import assert_owner_only_descriptor, owner_birth_descriptor
from synapse_fleet.nt_file_types import (
    FileAttributeTagInfo,
    FileBasicInformation,
    IoStatusBlock,
    ObjectAttributes,
    RenameInformation,
    UnicodeString,
)


def validate_leaf(name: str) -> bytes:
    """Encode one literal relative NT leaf, refusing streams and traversal."""
    if not name or name in {".", ".."} or any(c in name for c in "\\/:\0"):
        raise OSError(errno.EINVAL, "native object name must be one relative leaf")
    try:
        encoded = name.encode("utf-16le")
    except UnicodeError:
        raise OSError(errno.EINVAL, "native object name is not valid Unicode") from None
    if len(encoded) > 65_532:
        raise OSError(errno.ENAMETOOLONG, "native object name is too long")
    return encoded


def _open_relative(
    parent: int,
    encoded: bytes,
    *,
    kind: Literal["file", "directory", "any"],
    access: Literal["read", "write", "metadata", "delete", "lock"],
    disposition: Literal["open", "create", "open_or_create"],
    exclusive: bool,
    allow_replacement: bool,
) -> int:
    """Perform a single synchronous NT open using the retained root handle."""
    api = native_file_api()
    buffer = ctypes.create_string_buffer(encoded + b"\0\0")
    name = UnicodeString(len(encoded), len(encoded) + 2, ctypes.cast(buffer, ctypes.c_void_p))
    masks = {
        "read": 0x80100000,
        "write": 0xC0110000,
        "metadata": 0x00120080,
        "delete": 0x00130080,
        "lock": 0xC0100000,
    }
    if kind == "directory":
        # Safe directory handles deny delete sharing; requesting DELETE here
        # would make the next safe traversal conflict with this handle.
        mask = 0x001E01FF if access == "write" else 0x001200A9
        if access == "delete":
            mask |= 0x00010000
    else:
        mask = masks[access]
    sharing = 0 if exclusive else (3 if kind == "directory" or access == "lock" else 1)
    if (
        allow_replacement
        and not exclusive
        and kind != "directory"
        and access in {"read", "metadata"}
    ):
        sharing |= 4
    options = 0x00200020
    if kind == "directory":
        options |= 0x1
    elif kind == "file":
        options |= 0x40
        if access == "write":
            options |= 0x2
    choices = {"open": 1, "create": 2, "open_or_create": 3}
    with owner_birth_descriptor(directory=kind == "directory") as security:
        attributes = ObjectAttributes(
            ctypes.sizeof(ObjectAttributes),
            api.handle(parent),
            ctypes.pointer(name),
            0,
            security,
            None,
        )
        handle = ctypes.c_void_p()
        status = IoStatusBlock()
        api.check_status(
            int(
                api.function("nt", "NtCreateFile")(
                    ctypes.byref(handle),
                    mask,
                    ctypes.byref(attributes),
                    ctypes.byref(status),
                    None,
                    0x10 if kind == "directory" else 0x80,
                    sharing,
                    choices[disposition],
                    options,
                    None,
                    0,
                )
            )
        )
        if handle.value is None:
            raise OSError(errno.EIO, "native open returned no object handle")
        return api.take_handle(int(handle.value), writable=access in {"write", "lock"})


def attributes_at_descriptor(descriptor: int) -> int:
    """Read the held object's attributes and reject every reparse object."""
    api = native_file_api()
    tag = FileAttributeTagInfo()
    api.check_boolean(
        api.function("kernel", "GetFileInformationByHandleEx")(
            api.handle(descriptor),
            9,
            ctypes.byref(tag),
            ctypes.sizeof(tag),
        )
    )
    if tag.FileAttributes & 0x400:
        raise OSError(errno.ELOOP, "native reparse object is refused")
    return int(tag.FileAttributes)


def open_leaf_at(
    parent: int,
    name: str,
    *,
    kind: Literal["file", "directory", "any"] = "file",
    access: Literal["read", "write", "metadata", "delete", "lock"] = "read",
    disposition: Literal["open", "create", "open_or_create"] = "open",
    exclusive: bool = False,
    owner_only: bool = True,
    require_single_link: bool = True,
    allow_replacement: bool = False,
) -> int:
    """Open a literal leaf and validate custody before returning its descriptor.

    Parameters select kernel access and creation, never an absolute-path
    fallback. Callers own returned CRT descriptors and may use ordinary
    ``os.read``, ``os.write``, ``os.fstat``, ``os.fsync`` and ``os.close``.
    Journal operations require one link by default. An input reader may
    explicitly admit hardlinks while retaining type, reparse and owner checks.
    Replaceable snapshot reads can share deletion while denying in-place
    writes. Other readers retain their existing sharing policy.
    """
    if access == "lock" and kind != "file":
        raise OSError(errno.EINVAL, "native byte-range lock requires a regular file")
    encoded = validate_leaf(name)
    descriptor = _open_relative(
        parent,
        encoded,
        kind=kind,
        access=access,
        disposition=disposition,
        exclusive=exclusive,
        allow_replacement=allow_replacement,
    )
    try:
        attributes_at_descriptor(descriptor)
        metadata = os.fstat(descriptor)
        if kind == "file" and not stat.S_ISREG(metadata.st_mode):
            raise OSError(errno.EINVAL, "native journal object must be a regular file")
        if kind == "directory" and not stat.S_ISDIR(metadata.st_mode):
            raise OSError(errno.ENOTDIR, "native journal object must be a directory")
        if kind == "file" and require_single_link and metadata.st_nlink != 1:
            raise OSError(errno.EMLINK, "native journal file must have exactly one link")
        if owner_only:
            assert_owner_only_descriptor(descriptor)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _case_sensitive_directory(descriptor: int) -> bool:
    """Read case sensitivity from the same retained directory object."""
    api = native_file_api()
    flag = ctypes.c_uint32()
    status = IoStatusBlock()
    api.check_status(
        int(
            api.function("nt", "NtQueryInformationFile")(
                api.handle(descriptor),
                ctypes.byref(status),
                ctypes.byref(flag),
                ctypes.sizeof(flag),
                71,
            )
        )
    )
    return bool(flag.value & 1)


def require_case_sensitive_directory(descriptor: int, *, configure: bool = False) -> None:
    """Require case-separated peer identities without changing a reader's state.

    Only a creator passing ``configure=True`` may enable the flag. Windows
    refuses the change on populated directories; their migration remains an
    explicit operator action. Readers wait up to one second for a concurrent
    creator to finish on the same held object, then refuse an uninitialised namespace instead
    of silently changing its directory attributes or combining peer identities.

    Parameters
    ----------
    descriptor : int
        Held native directory descriptor.
    configure : bool, default=False
        Permit initialising the attribute during an explicit creation operation.

    Raises
    ------
    OSError
        The namespace is uninitialised, populated migration is required, or
        querying, configuring, or flushing the actual directory fails.
    """
    if _case_sensitive_directory(descriptor):
        return
    if not configure:
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            time.sleep(0.005)
            if _case_sensitive_directory(descriptor):
                return
        raise OSError(
            errno.EPERM,
            "native state directory requires case sensitivity; initialise it before reading",
        )
    native_file_api().set_information(descriptor, ctypes.c_uint32(1), 71)
    os.fsync(descriptor)


def stat_leaf_at(parent: int, name: str, *, allow_replacement: bool = False) -> os.stat_result:
    """Return stable no-follow metadata beneath one held directory."""
    descriptor = open_leaf_at(
        parent,
        name,
        kind="any",
        access="metadata",
        owner_only=False,
        allow_replacement=allow_replacement,
    )
    try:
        return os.fstat(descriptor)
    finally:
        os.close(descriptor)


def replace_leaf_at(
    source_parent: int,
    source: str,
    target_parent: int,
    target: str,
    *,
    allow_open_readers: bool = False,
) -> None:
    """Rename a held source object to one literal target beneath a held directory.

    Snapshot publication shares reads on the publication handle as well as
    retaining old readers through the extended replacement flags. A reader
    can therefore open the new generation before the publisher closes its
    handle. In-place writes remain excluded. The default stays exclusive.
    """
    encoded = validate_leaf(target)
    api = native_file_api()
    descriptor = open_leaf_at(
        source_parent, source, access="delete", exclusive=not allow_open_readers
    )
    try:
        buffer = ctypes.create_string_buffer(ctypes.sizeof(RenameInformation) + len(encoded))
        record = RenameInformation.from_buffer(buffer)
        record.ReplaceIfExists = 3 if allow_open_readers else 1
        record.RootDirectory = api.handle(target_parent)
        record.FileNameLength = len(encoded)
        ctypes.memmove(
            ctypes.addressof(buffer) + RenameInformation.FileName.offset, encoded, len(encoded)
        )
        api.set_information(descriptor, buffer, 65 if allow_open_readers else 10)
    finally:
        os.close(descriptor)


def remove_leaf_at(parent: int, name: str, *, directory: bool = False) -> None:
    """Delete one held object while retaining normal open-handle exclusion."""
    descriptor = open_leaf_at(
        parent,
        name,
        kind="directory" if directory else "file",
        access="delete",
        exclusive=True,
    )
    try:
        if directory:
            native_file_api().set_information(descriptor, ctypes.c_uint8(1), 13)
        else:
            native_file_api().set_information(descriptor, ctypes.c_uint32(0x11), 64)
    finally:
        os.close(descriptor)


def seal_leaf_at(parent: int, name: str) -> None:
    """Set the read-only attribute on a held owner file and sync that file."""
    descriptor = open_leaf_at(parent, name, access="write", exclusive=True)
    try:
        existing = attributes_at_descriptor(descriptor)
        record = FileBasicInformation(0, 0, 0, 0, (existing & ~0x80) | 1)
        native_file_api().set_information(descriptor, record, 4)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def directory_view(descriptor: int, *, writable: bool = False) -> int:
    """Reopen the held object and prove its identity before using the new view."""
    reopened = native_file_api().reopen_directory(descriptor, writable=writable)
    try:
        attributes_at_descriptor(reopened)
        before = os.fstat(descriptor)
        after = os.fstat(reopened)
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise OSError(errno.EIO, "native directory scan identity differs")
        return reopened
    except BaseException:
        os.close(reopened)
        raise


def directory_names_at(parent: int) -> Iterator[str]:
    """Enumerate valid Unicode leaves through an independent kernel cursor.

    Parameters
    ----------
    parent : int
        Retained directory descriptor whose identity stays under caller custody.

    Yields
    ------
    str
        A complete relative name decoded from the native UTF-16 directory record.

    Raises
    ------
    OSError
        If a native record is truncated, invalid Unicode, or cannot be read.
        The caller retains its parent descriptor after enumeration refuses.
    """
    descriptor = directory_view(parent)
    api = native_file_api()
    try:
        restart = True
        while True:
            buffer = ctypes.create_string_buffer(65_536)
            status = IoStatusBlock()
            result = int(
                api.function("nt", "NtQueryDirectoryFile")(
                    api.handle(descriptor),
                    None,
                    None,
                    None,
                    ctypes.byref(status),
                    buffer,
                    len(buffer),
                    12,
                    0,
                    None,
                    int(restart),
                )
            )
            restart = False
            if result & 0xFFFFFFFF == 0x80000006:
                return
            api.check_status(result)
            if not 0 < status.Information <= len(buffer):
                raise OSError(errno.EIO, "native directory scan made no progress")
            raw = buffer.raw[: status.Information]
            offset = 0
            while True:
                if offset + 12 > len(raw):
                    raise OSError(errno.EIO, "native directory record is truncated")
                next_offset, _, size = struct.unpack_from("<III", raw, offset)
                end = offset + 12 + size
                if size % 2 or end > len(raw):
                    raise OSError(errno.EIO, "native directory name is truncated")
                try:
                    name = raw[offset + 12 : end].decode("utf-16le")
                except UnicodeDecodeError:
                    raise OSError(
                        errno.EINVAL, "native directory name is not valid Unicode"
                    ) from None
                if name not in {".", ".."}:
                    yield name
                if not next_offset:
                    break
                if next_offset < 12 + size or offset + next_offset >= len(raw):
                    raise OSError(errno.EIO, "native directory record offset is invalid")
                offset += next_offset
    finally:
        os.close(descriptor)
