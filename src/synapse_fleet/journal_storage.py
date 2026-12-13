# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — crash-durable peer-journal storage primitives
"""Order journal and cursor persistence so a cursor never leads durable data."""

from __future__ import annotations

import contextlib
import errno
import os
import re
import secrets
import stat
from pathlib import Path

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_filesystem import stat_at
from synapse_fleet.journal_policy import MAX_SEGMENT_MAX_BYTES
from synapse_fleet.safe_input_files import (
    UnsafeInputFileError,
    read_owner_only_file_at,
)

_CURSOR_PATTERN = re.compile(r"^[0-9]+$")

MAX_JOURNAL_APPEND_BYTES = 8 * 1024 * 1024
"""Largest single encoded append batch accepted by the storage boundary."""

MAX_ACTIVE_JOURNAL_BYTES = MAX_SEGMENT_MAX_BYTES + MAX_JOURNAL_APPEND_BYTES
"""Hard recovery ceiling: maximum configured suffix plus one durable batch."""

MAX_CURSOR_BYTES = 32
"""Maximum accepted decimal cursor representation."""


def _write_all(file_descriptor: int, data: bytes) -> None:
    """Write every byte or raise without treating a short write as success."""
    remaining = memoryview(data)
    while remaining:
        written = os.write(file_descriptor, remaining)
        if written <= 0:
            raise OSError("write returned no progress")
        remaining = remaining[written:]


def _sync_file(file_descriptor: int) -> None:
    """Synchronise one open file descriptor."""
    os.fsync(file_descriptor)


def _sync_parent_descriptor(file_descriptor: int) -> None:
    """Synchronise one already-validated parent directory descriptor."""
    os.fsync(file_descriptor)


def _replace(
    source: str,
    destination: str,
    source_dir_fd: int | None = None,
    destination_dir_fd: int | None = None,
    *,
    allow_open_readers: bool = False,
) -> None:
    """Replace one path atomically."""
    if os.name == "nt":
        from synapse_fleet.nt_file_ops import replace_leaf_at

        if source_dir_fd is None or destination_dir_fd is None:
            raise OSError(errno.EINVAL, "native replacement requires held directories")
        replace_leaf_at(
            source_dir_fd,
            source,
            destination_dir_fd,
            destination,
            allow_open_readers=allow_open_readers,
        )
        return
    os.replace(
        source,
        destination,
        src_dir_fd=source_dir_fd,
        dst_dir_fd=destination_dir_fd,
    )


def _open_owner_directory_descriptor(path: Path) -> int:
    """Open one owner-only directory through a complete no-follow traversal."""
    if os.name == "nt":
        from synapse_fleet.journal_windows import open_directory

        return open_directory(path)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    if os.name != "posix" or not nofollow or not directory or not hasattr(os, "geteuid"):
        raise OSError(errno.ENOTSUP, "secure state-directory traversal is unavailable")
    absolute = Path(os.path.abspath(path))
    components = absolute.parts[1:]
    if not components:
        raise OSError(errno.EPERM, "filesystem anchor is not an owned state directory")
    flags = (
        os.O_RDONLY
        | directory
        | nofollow
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    descriptor = os.open(absolute.anchor, flags)
    try:
        for component in components:
            child = os.open(component, flags, dir_fd=descriptor)
            previous, descriptor = descriptor, child
            os.close(previous)
        metadata = os.fstat(descriptor)
        mode = stat.S_IMODE(metadata.st_mode)
        if metadata.st_uid != os.geteuid() or mode != 0o700:
            raise OSError(
                errno.EPERM,
                f"state directory must be effective-user-owned mode 0700, got {mode:04o}",
            )
        result = descriptor
        descriptor = -1
        return result
    finally:
        if descriptor >= 0:
            closing, descriptor = descriptor, -1
            os.close(closing)


def _owner_file_exists(parent_descriptor: int, filename: str) -> bool:
    """Return whether one leaf exists beneath a held directory descriptor."""
    try:
        stat_at(parent_descriptor, filename)
    except FileNotFoundError:
        return False
    return True


def read_journal_at(parent_descriptor: int, filename: str, peer_id: str) -> bytes:
    """Read one journal leaf beneath a held validated parent directory."""
    try:
        if not _owner_file_exists(parent_descriptor, filename):
            return b""
        return read_owner_only_file_at(
            parent_descriptor,
            filename,
            label=f"journal for {peer_id!r}",
            max_bytes=MAX_ACTIVE_JOURNAL_BYTES,
            expected_posix_mode=0o600,
            require_single_link=True,
        )
    except (OSError, UnsafeInputFileError):
        raise JournalIntegrityError(f"journal for {peer_id!r} is unreadable") from None


def read_journal(path: Path, peer_id: str) -> bytes:
    """Read one journal file, treating absence as an empty mirror.

    Parameters
    ----------
    path : Path
        Journal JSONL path.
    peer_id : str
        Peer named in bounded errors.

    Returns
    -------
    bytes
        Captured journal bytes, or empty bytes when no journal exists.

    Raises
    ------
    JournalIntegrityError
        If the journal exists but cannot be read.
    """
    try:
        parent_descriptor = _open_owner_directory_descriptor(path.parent)
    except OSError:
        raise JournalIntegrityError(f"journal for {peer_id!r} is unreadable") from None
    try:
        return read_journal_at(parent_descriptor, path.name, peer_id)
    finally:
        closing, parent_descriptor = parent_descriptor, -1
        os.close(closing)


def read_cursor_at(parent_descriptor: int, filename: str, peer_id: str) -> int:
    """Read one cursor leaf beneath a held validated parent directory."""
    try:
        if not _owner_file_exists(parent_descriptor, filename):
            return 0
        encoded = read_owner_only_file_at(
            parent_descriptor,
            filename,
            label=f"cursor file for {peer_id!r}",
            max_bytes=MAX_CURSOR_BYTES,
            expected_posix_mode=0o600,
            require_single_link=True,
        )
    except (OSError, UnsafeInputFileError):
        raise JournalIntegrityError(f"cursor file for {peer_id!r} is unreadable") from None
    try:
        raw = encoded.decode("ascii")
    except UnicodeError:
        raise JournalIntegrityError(f"cursor file for {peer_id!r} is unreadable") from None
    if _CURSOR_PATTERN.fullmatch(raw) is None:
        raise JournalIntegrityError(f"cursor file for {peer_id!r} is corrupt: {raw!r}")
    return int(raw)


def cursor_exists_at(parent_descriptor: int, filename: str, peer_id: str) -> bool:
    """Return whether one cursor leaf exists beneath a held parent."""
    try:
        return _owner_file_exists(parent_descriptor, filename)
    except OSError:
        raise JournalIntegrityError(f"cursor file for {peer_id!r} is unreadable") from None


def read_cursor(path: Path, peer_id: str) -> int:
    """Read one exact non-negative decimal cursor.

    Parameters
    ----------
    path : Path
        Cursor file path.
    peer_id : str
        Peer named in bounded errors.

    Returns
    -------
    int
        Persisted cursor, or zero when no cursor exists.

    Raises
    ------
    JournalIntegrityError
        If the file is unreadable or is not an exact non-negative decimal.
    """
    try:
        parent_descriptor = _open_owner_directory_descriptor(path.parent)
    except OSError:
        raise JournalIntegrityError(f"cursor file for {peer_id!r} is unreadable") from None
    try:
        return read_cursor_at(parent_descriptor, path.name, peer_id)
    finally:
        closing, parent_descriptor = parent_descriptor, -1
        os.close(closing)


def append_journal_at(
    parent_descriptor: int,
    filename: str,
    peer_id: str,
    data: bytes,
) -> None:
    """Append one journal beneath an already-held parent directory.

    Parameters
    ----------
    parent_descriptor : int
        Held validated journal-directory descriptor.
    filename : str
        Journal leaf name.
    peer_id : str
        Peer named in bounded errors.
    data : bytes
        Complete prevalidated JSONL batch.

    Raises
    ------
    JournalIntegrityError
        If open, permission restriction, write, file fsync, or directory fsync
        fails. The cursor is untouched.
    """
    if len(data) > MAX_JOURNAL_APPEND_BYTES:
        raise JournalIntegrityError(
            f"journal append for {peer_id!r} exceeds {MAX_JOURNAL_APPEND_BYTES} bytes"
        )
    descriptor = -1
    try:
        if os.name == "nt":
            from synapse_fleet.nt_file_ops import open_leaf_at

            descriptor = open_leaf_at(
                parent_descriptor,
                filename,
                access="write",
                disposition="open_or_create",
                exclusive=True,
            )
            if os.fstat(descriptor).st_size > MAX_ACTIVE_JOURNAL_BYTES - len(data):
                raise OSError(errno.EFBIG, "native journal append exceeds its size bound")
            os.lseek(descriptor, 0, os.SEEK_END)
            _write_all(descriptor, data)
            _sync_file(descriptor)
            closing, descriptor = descriptor, -1
            os.close(closing)
            _sync_parent_descriptor(parent_descriptor)
            return
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        directory = getattr(os, "O_DIRECTORY", 0)
        if os.name != "nt" and (
            os.name != "posix" or not nofollow or not directory or not hasattr(os, "geteuid")
        ):
            raise OSError(errno.ENOTSUP, "secure journal append is unavailable")
        if (
            not filename
            or filename in {".", ".."}
            or "\x00" in filename
            or Path(filename).parts != (filename,)
        ):
            raise OSError(errno.EINVAL, "journal name must be one relative leaf")
        file_flags = (
            os.O_WRONLY
            | os.O_APPEND
            | os.O_CREAT
            | nofollow
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        descriptor = os.open(filename, file_flags, 0o600, dir_fd=parent_descriptor)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise OSError(errno.EINVAL, "journal must be a regular file")
        if metadata.st_nlink != 1:
            raise OSError(
                errno.EMLINK,
                f"journal must have exactly one link, found {metadata.st_nlink}",
            )
        if metadata.st_uid != os.geteuid():
            raise OSError(errno.EPERM, "journal is not owned by the effective user")
        if metadata.st_size > MAX_ACTIVE_JOURNAL_BYTES - len(data):
            raise OSError(
                errno.EFBIG,
                f"journal append would exceed {MAX_ACTIVE_JOURNAL_BYTES} bytes",
            )
        os.fchmod(descriptor, 0o600)
        _write_all(descriptor, data)
        _sync_file(descriptor)
        closing, descriptor = descriptor, -1
        os.close(closing)
        _sync_parent_descriptor(parent_descriptor)
    except OSError:
        raise JournalIntegrityError(f"cannot persist journal for {peer_id!r}") from None
    finally:
        if descriptor >= 0:
            closing, descriptor = descriptor, -1
            os.close(closing)


def append_journal(path: Path, peer_id: str, data: bytes) -> None:
    """Append and sync bytes through one safely opened parent directory."""
    try:
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        directory = getattr(os, "O_DIRECTORY", 0)
        if os.name != "nt" and (
            os.name != "posix" or not nofollow or not directory or not hasattr(os, "geteuid")
        ):
            raise OSError(errno.ENOTSUP, "secure journal append is unavailable")
        parent_descriptor = _open_owner_directory_descriptor(path.parent)
    except OSError:
        raise JournalIntegrityError(f"cannot persist journal for {peer_id!r}") from None
    try:
        append_journal_at(parent_descriptor, path.name, peer_id, data)
    finally:
        closing, parent_descriptor = parent_descriptor, -1
        os.close(closing)


def replace_cursor_at(
    parent_descriptor: int,
    filename: str,
    peer_id: str,
    cursor: int,
) -> None:
    """Replace one cursor beneath an already-held parent directory.

    Parameters
    ----------
    parent_descriptor : int
        Held validated cursor-directory descriptor.
    filename : str
        Cursor leaf name.
    peer_id : str
        Peer named in bounded errors.
    cursor : int
        Exact non-negative integer whose decimal form fits ``MAX_CURSOR_BYTES``.

    Raises
    ------
    JournalIntegrityError
        If the cursor is invalid or temporary creation, write, file fsync,
        replace, or directory fsync fails. Invalid cursors are refused before
        temporary-file creation. Unique temporary files are removed on failure.
    """
    if type(cursor) is not int or not 0 <= cursor < 10**MAX_CURSOR_BYTES:
        raise JournalIntegrityError(
            f"cursor for {peer_id!r} must be a non-negative integer below {10**MAX_CURSOR_BYTES}"
        )
    descriptor = -1
    temporary: str | None = None
    try:
        if os.name == "nt":
            from synapse_fleet.journal_atomic import atomic_replace_bytes_at

            atomic_replace_bytes_at(
                parent_descriptor,
                filename,
                str(cursor).encode("ascii"),
                label=f"cursor file for {peer_id!r}",
            )
            return
        if (
            not filename
            or filename in {".", ".."}
            or "\x00" in filename
            or Path(filename).parts != (filename,)
        ):
            raise OSError(errno.EINVAL, "cursor name must be one relative leaf")
        temporary = f".{filename}.{secrets.token_hex(16)}.tmp"
        descriptor = os.open(
            temporary,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0),
            0o600,
            dir_fd=parent_descriptor,
        )
        os.fchmod(descriptor, 0o600)
        _write_all(descriptor, str(cursor).encode("ascii"))
        _sync_file(descriptor)
        closing, descriptor = descriptor, -1
        os.close(closing)
        _replace(temporary, filename, parent_descriptor, parent_descriptor)
        temporary = None
        _sync_parent_descriptor(parent_descriptor)
    except (OSError, JournalIntegrityError):
        raise JournalIntegrityError(f"cannot persist cursor for {peer_id!r}") from None
    finally:
        if descriptor >= 0:
            closing, descriptor = descriptor, -1
            os.close(closing)
        if temporary is not None:
            with contextlib.suppress(OSError):
                os.unlink(temporary, dir_fd=parent_descriptor)


def replace_cursor(path: Path, peer_id: str, cursor: int) -> None:
    """Replace one cursor through one safely opened parent directory."""
    try:
        parent_descriptor = _open_owner_directory_descriptor(path.parent)
    except OSError:
        raise JournalIntegrityError(f"cannot persist cursor for {peer_id!r}") from None
    try:
        replace_cursor_at(parent_descriptor, path.name, peer_id, cursor)
    finally:
        closing, parent_descriptor = parent_descriptor, -1
        os.close(closing)
