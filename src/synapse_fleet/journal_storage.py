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
import os
import re
import tempfile
from pathlib import Path

from synapse_fleet.journal_codec import JournalIntegrityError

_CURSOR_PATTERN = re.compile(r"^[0-9]+$")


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


def _sync_directory(path: Path) -> None:
    """Synchronise directory-entry updates."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _replace(source: str, destination: Path) -> None:
    """Replace one path atomically."""
    os.replace(source, destination)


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
        return path.read_bytes()
    except FileNotFoundError:
        return b""
    except OSError as exc:
        raise JournalIntegrityError(f"journal for {peer_id!r} is unreadable: {exc}") from exc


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
        raw = path.read_text(encoding="ascii")
    except FileNotFoundError:
        return 0
    except (OSError, UnicodeError) as exc:
        raise JournalIntegrityError(f"cursor file for {peer_id!r} is unreadable: {exc}") from exc
    if _CURSOR_PATTERN.fullmatch(raw) is None:
        raise JournalIntegrityError(f"cursor file for {peer_id!r} is corrupt: {raw!r}")
    return int(raw)


def append_journal(path: Path, peer_id: str, data: bytes) -> None:
    """Append and synchronise validated journal bytes before cursor work.

    Parameters
    ----------
    path : Path
        Journal JSONL path.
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
    descriptor = -1
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        os.fchmod(descriptor, 0o600)
        _write_all(descriptor, data)
        _sync_file(descriptor)
        os.close(descriptor)
        descriptor = -1
        _sync_directory(path.parent)
    except OSError as exc:
        raise JournalIntegrityError(f"cannot persist journal for {peer_id!r}: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def replace_cursor(path: Path, peer_id: str, cursor: int) -> None:
    """Atomically and durably replace an owner-only cursor file.

    Parameters
    ----------
    path : Path
        Final cursor path.
    peer_id : str
        Peer named in bounded errors.
    cursor : int
        Verified journal tail to persist.

    Raises
    ------
    JournalIntegrityError
        If temporary creation, write, file fsync, replace, or directory fsync
        fails. Unique temporary files are removed on failure.
    """
    descriptor = -1
    temporary: str | None = None
    try:
        descriptor, temporary = tempfile.mkstemp(
            prefix=f".{path.name}.",
            suffix=".tmp",
            dir=path.parent,
        )
        os.fchmod(descriptor, 0o600)
        _write_all(descriptor, str(cursor).encode("ascii"))
        _sync_file(descriptor)
        os.close(descriptor)
        descriptor = -1
        _replace(temporary, path)
        temporary = None
        _sync_directory(path.parent)
    except OSError as exc:
        raise JournalIntegrityError(f"cannot persist cursor for {peer_id!r}: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary is not None:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
