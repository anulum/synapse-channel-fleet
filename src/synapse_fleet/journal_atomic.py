# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — atomic journal metadata storage
"""Persist manifests, checkpoints, and retention plans with fsync ordering."""

from __future__ import annotations

import contextlib
import os
import tempfile
from pathlib import Path

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_storage import _sync_directory, _sync_file, _write_all


def ensure_owner_directory(path: Path, *, label: str) -> None:
    """Create an owner-only directory and fsync it plus its parent.

    Parameters
    ----------
    path : Path
        Directory to create or tighten.
    label : str
        Bounded object name used only in errors.

    Raises
    ------
    JournalIntegrityError
        If creation, chmod, or directory fsync fails.
    """
    try:
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, 0o700)
        _sync_directory(path)
        _sync_directory(path.parent)
    except OSError as exc:
        raise JournalIntegrityError(f"cannot prepare {label}: {exc}") from exc


def atomic_replace_bytes(path: Path, data: bytes, *, label: str) -> None:
    """Atomically replace one owner-only metadata file and fsync its directory.

    Parameters
    ----------
    path : Path
        Final metadata path in an existing directory.
    data : bytes
        Complete prevalidated bytes.
    label : str
        Bounded operator-facing object name used only in errors.

    Raises
    ------
    JournalIntegrityError
        If temporary creation, write, fsync, replacement, or directory fsync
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
        _write_all(descriptor, data)
        _sync_file(descriptor)
        os.close(descriptor)
        descriptor = -1
        os.replace(temporary, path)
        temporary = None
        _sync_directory(path.parent)
    except OSError as exc:
        raise JournalIntegrityError(f"cannot persist {label}: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary is not None:
            with contextlib.suppress(OSError):
                os.unlink(temporary)


def durable_rename(source: Path, destination: Path, *, label: str) -> None:
    """Rename one file and fsync every affected directory.

    Parameters
    ----------
    source, destination : Path
        Existing source and final path on the same filesystem.
    label : str
        Bounded object name used only in errors.

    Raises
    ------
    JournalIntegrityError
        If replacement or directory fsync fails.
    """
    try:
        os.replace(source, destination)
        _sync_directory(destination.parent)
        if source.parent != destination.parent:
            _sync_directory(source.parent)
    except OSError as exc:
        raise JournalIntegrityError(f"cannot rename {label}: {exc}") from exc


def durable_unlink(path: Path, *, label: str, missing_ok: bool = False) -> None:
    """Remove one file and fsync its directory.

    Parameters
    ----------
    path : Path
        File to remove.
    label : str
        Bounded object name used only in errors.
    missing_ok : bool
        Treat an already absent path as complete.

    Raises
    ------
    JournalIntegrityError
        If removal or directory fsync fails.
    """
    try:
        path.unlink(missing_ok=missing_ok)
        _sync_directory(path.parent)
    except OSError as exc:
        raise JournalIntegrityError(f"cannot remove {label}: {exc}") from exc


def durable_rmdir(path: Path, *, label: str, missing_ok: bool = False) -> None:
    """Remove one empty directory and fsync its parent.

    Parameters
    ----------
    path : Path
        Empty directory to remove.
    label : str
        Bounded object name used only in errors.
    missing_ok : bool
        Treat an already absent directory as complete.

    Raises
    ------
    JournalIntegrityError
        If removal or parent-directory fsync fails.
    """
    try:
        path.rmdir()
    except FileNotFoundError:
        if missing_ok:
            return
        raise JournalIntegrityError(f"cannot remove {label}: path is missing") from None
    except OSError as exc:
        raise JournalIntegrityError(f"cannot remove {label}: {exc}") from exc
    try:
        _sync_directory(path.parent)
    except OSError as exc:
        raise JournalIntegrityError(f"cannot persist removal of {label}: {exc}") from exc


def seal_read_only(path: Path, *, label: str) -> None:
    """Make an existing segment owner-read-only and durably record the mode.

    Parameters
    ----------
    path : Path
        Segment file already closed after data fsync.
    label : str
        Bounded object name used only in errors.

    Raises
    ------
    JournalIntegrityError
        If chmod, file fsync, or directory fsync fails.
    """
    descriptor = -1
    try:
        os.chmod(path, 0o400)
        descriptor = os.open(path, os.O_RDONLY)
        _sync_file(descriptor)
        os.close(descriptor)
        descriptor = -1
        _sync_directory(path.parent)
    except OSError as exc:
        raise JournalIntegrityError(f"cannot seal {label}: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
