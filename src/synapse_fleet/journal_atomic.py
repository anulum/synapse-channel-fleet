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
import errno
import os
import secrets
import stat
from pathlib import Path

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_storage import (
    _replace,
    _sync_directory,
    _sync_file,
    _sync_parent_descriptor,
    _write_all,
)

_DIRECTORY_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
"""Immutable platform capability used by secure directory traversal."""


def _validate_relative_leaf(name: str) -> None:
    """Require one non-special relative filesystem leaf."""
    if not name or name in {".", ".."} or Path(name).parts != (name,):
        raise OSError(errno.EINVAL, "name must be one relative leaf")


def open_owner_directory_nofollow(
    path: Path,
    *,
    label: str,
    missing_ok: bool = False,
) -> int | None:
    """Open one effective-user-owned mode-0700 directory without link traversal.

    Parameters
    ----------
    path : Path
        Directory whose complete component chain must be opened without
        following symbolic links.
    label : str
        Bounded object name used only in errors.
    missing_ok : bool, optional
        Return ``None`` when any component is absent.

    Returns
    -------
    int | None
        Held final-directory descriptor, or ``None`` when explicitly allowed
        and the path is absent. The caller owns a returned descriptor.

    Raises
    ------
    JournalIntegrityError
        If secure traversal is unavailable or the final directory has unsafe
        type, ownership, or permissions.
    """
    descriptor = -1
    try:
        nofollow = _DIRECTORY_NOFOLLOW
        directory = getattr(os, "O_DIRECTORY", 0)
        if os.name != "posix" or not nofollow or not directory or not hasattr(os, "geteuid"):
            raise OSError(errno.ENOTSUP, "secure directory traversal is unavailable")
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
        for component in components:
            child = os.open(component, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        metadata = os.fstat(descriptor)
        mode = stat.S_IMODE(metadata.st_mode)
        if not stat.S_ISDIR(metadata.st_mode):
            raise OSError(errno.ENOTDIR, "owned state path is not a directory")
        if metadata.st_uid != os.geteuid() or mode != 0o700:
            raise OSError(
                errno.EPERM,
                f"owned state directory must be effective-user-owned mode 0700, got {mode:04o}",
            )
        result = descriptor
        descriptor = -1
        return result
    except FileNotFoundError:
        if missing_ok:
            return None
        raise JournalIntegrityError(f"cannot open {label}: path is missing") from None
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            raise JournalIntegrityError(
                f"cannot open {label}: path component is not a directory"
            ) from exc
        raise JournalIntegrityError(f"cannot open {label}: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def open_owner_subdirectory_nofollow(
    parent_descriptor: int,
    name: str,
    *,
    label: str,
    missing_ok: bool = False,
) -> int | None:
    """Open one owner-only child directory relative to a held parent."""
    descriptor = -1
    try:
        nofollow = _DIRECTORY_NOFOLLOW
        directory = getattr(os, "O_DIRECTORY", 0)
        if os.name != "posix" or not nofollow or not directory or not hasattr(os, "geteuid"):
            raise OSError(errno.ENOTSUP, "secure directory traversal is unavailable")
        _validate_relative_leaf(name)
        flags = (
            os.O_RDONLY
            | directory
            | nofollow
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        descriptor = os.open(name, flags, dir_fd=parent_descriptor)
        metadata = os.fstat(descriptor)
        mode = stat.S_IMODE(metadata.st_mode)
        if not stat.S_ISDIR(metadata.st_mode):
            raise OSError(errno.ENOTDIR, "owned state path is not a directory")
        if metadata.st_uid != os.geteuid() or mode != 0o700:
            raise OSError(
                errno.EPERM,
                f"owned state directory must be effective-user-owned mode 0700, got {mode:04o}",
            )
        result = descriptor
        descriptor = -1
        return result
    except FileNotFoundError:
        if missing_ok:
            return None
        raise JournalIntegrityError(f"cannot open {label}: path is missing") from None
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            raise JournalIntegrityError(
                f"cannot open {label}: path component is not a directory"
            ) from exc
        raise JournalIntegrityError(f"cannot open {label}: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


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
    descriptor = -1
    try:
        nofollow = _DIRECTORY_NOFOLLOW
        directory = getattr(os, "O_DIRECTORY", 0)
        if os.name != "posix" or not nofollow or not directory or not hasattr(os, "geteuid"):
            raise OSError(errno.ENOTSUP, "secure directory traversal is unavailable")
        absolute = Path(os.path.abspath(path))
        components = absolute.parts[1:]
        if not components:
            raise OSError(errno.EPERM, "filesystem anchor cannot be an owned state directory")
        flags = (
            os.O_RDONLY
            | directory
            | nofollow
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        descriptor = os.open(absolute.anchor, flags)
        for index, component in enumerate(components):
            child = -1
            try:
                created = False
                try:
                    child = os.open(component, flags, dir_fd=descriptor)
                except FileNotFoundError:
                    os.mkdir(component, 0o700, dir_fd=descriptor)
                    os.fsync(descriptor)
                    child = os.open(component, flags, dir_fd=descriptor)
                    created = True
                metadata = os.stat(child)
                final = index == len(components) - 1
                if created or final:
                    if not stat.S_ISDIR(metadata.st_mode):
                        raise OSError(errno.ENOTDIR, "owned state path is not a directory")
                    if metadata.st_uid != os.geteuid():
                        raise OSError(
                            errno.EPERM,
                            "owned state directory is not owned by the effective user",
                        )
                    os.fchmod(child, 0o700)
                    os.fsync(child)
                if final:
                    os.fsync(descriptor)
            except BaseException:
                if child >= 0:
                    os.close(child)
                raise
            os.close(descriptor)
            descriptor = child
    except OSError as exc:
        raise JournalIntegrityError(f"cannot prepare {label}: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def ensure_owner_subdirectory(
    parent_descriptor: int,
    name: str,
    *,
    label: str,
) -> int:
    """Create or open one owner-only child beneath a held parent descriptor.

    The caller owns the returned descriptor. Creation and its parent directory
    entry are synchronised before the child is returned.
    """
    try:
        opened = open_owner_subdirectory_nofollow(
            parent_descriptor,
            name,
            label=label,
            missing_ok=True,
        )
        if opened is not None:
            return opened
        _validate_relative_leaf(name)
        try:
            os.mkdir(name, 0o700, dir_fd=parent_descriptor)
            _sync_parent_descriptor(parent_descriptor)
        except FileExistsError:
            pass
        opened = open_owner_subdirectory_nofollow(
            parent_descriptor,
            name,
            label=label,
        )
        if opened is None:  # pragma: no cover - missing_ok is false
            raise AssertionError("required owner subdirectory was not opened")
        return opened
    except JournalIntegrityError:
        raise
    except OSError as exc:
        raise JournalIntegrityError(f"cannot prepare {label}: {exc}") from exc


def atomic_replace_bytes_at(
    directory_descriptor: int,
    filename: str,
    data: bytes,
    *,
    label: str,
) -> None:
    """Atomically replace metadata beneath one already-held directory."""
    file_descriptor = -1
    temporary: str | None = None
    try:
        _validate_relative_leaf(filename)
        temporary = f".{filename}.{secrets.token_hex(16)}.tmp"
        flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | _DIRECTORY_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        )
        file_descriptor = os.open(
            temporary,
            flags,
            0o600,
            dir_fd=directory_descriptor,
        )
        os.fchmod(file_descriptor, 0o600)
        _write_all(file_descriptor, data)
        _sync_file(file_descriptor)
        os.close(file_descriptor)
        file_descriptor = -1
        _replace(
            temporary,
            filename,
            directory_descriptor,
            directory_descriptor,
        )
        temporary = None
        _sync_parent_descriptor(directory_descriptor)
    except OSError as exc:
        raise JournalIntegrityError(f"cannot persist {label}: {exc}") from exc
    finally:
        if file_descriptor >= 0:
            with contextlib.suppress(OSError):
                os.close(file_descriptor)
        if temporary is not None:
            with contextlib.suppress(OSError):
                os.unlink(temporary, dir_fd=directory_descriptor)


def atomic_replace_bytes(path: Path, data: bytes, *, label: str) -> None:
    """Atomically replace metadata through one held owner-directory descriptor.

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
    directory_descriptor = -1
    try:
        opened_directory = open_owner_directory_nofollow(
            path.parent,
            label=f"{label} directory",
        )
        if opened_directory is None:  # pragma: no cover - missing_ok is false
            raise AssertionError("required metadata directory was not opened")
        directory_descriptor = opened_directory
        atomic_replace_bytes_at(directory_descriptor, path.name, data, label=label)
    finally:
        if directory_descriptor >= 0:  # pragma: no branch - open assigns or raises
            with contextlib.suppress(OSError):
                os.close(directory_descriptor)


def durable_rename_at(
    source_directory_descriptor: int,
    source_name: str,
    destination_directory_descriptor: int,
    destination_name: str,
    *,
    label: str,
) -> None:
    """Rename one leaf between held directories and sync both entries."""
    try:
        _validate_relative_leaf(source_name)
        _validate_relative_leaf(destination_name)
        _replace(
            source_name,
            destination_name,
            source_directory_descriptor,
            destination_directory_descriptor,
        )
        _sync_parent_descriptor(destination_directory_descriptor)
        if source_directory_descriptor != destination_directory_descriptor:
            _sync_parent_descriptor(source_directory_descriptor)
    except OSError as exc:
        raise JournalIntegrityError(f"cannot rename {label}: {exc}") from exc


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


def durable_unlink_at(
    directory_descriptor: int,
    filename: str,
    *,
    label: str,
    missing_ok: bool = False,
) -> None:
    """Remove one leaf beneath a held directory and sync its directory entry."""
    try:
        _validate_relative_leaf(filename)
        os.unlink(filename, dir_fd=directory_descriptor)
        _sync_parent_descriptor(directory_descriptor)
    except FileNotFoundError:
        if not missing_ok:
            raise JournalIntegrityError(f"cannot remove {label}: path is missing") from None
    except OSError as exc:
        raise JournalIntegrityError(f"cannot remove {label}: {exc}") from exc


def durable_rmdir_at(
    parent_descriptor: int,
    name: str,
    *,
    label: str,
    missing_ok: bool = False,
) -> None:
    """Remove one empty child beneath a held directory and sync its entry."""
    try:
        _validate_relative_leaf(name)
        os.rmdir(name, dir_fd=parent_descriptor)
        _sync_parent_descriptor(parent_descriptor)
    except FileNotFoundError:
        if not missing_ok:
            raise JournalIntegrityError(f"cannot remove {label}: path is missing") from None
    except OSError as exc:
        raise JournalIntegrityError(f"cannot remove {label}: {exc}") from exc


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


def seal_read_only_at(directory_descriptor: int, filename: str, *, label: str) -> None:
    """Seal one regular owner-only leaf beneath a held directory."""
    descriptor = -1
    try:
        _validate_relative_leaf(filename)
        nofollow = _DIRECTORY_NOFOLLOW
        if os.name != "posix" or not nofollow or not hasattr(os, "geteuid"):
            raise OSError(errno.ENOTSUP, "secure segment sealing is unavailable")
        descriptor = os.open(
            filename,
            os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0),
            dir_fd=directory_descriptor,
        )
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise OSError(errno.EINVAL, "segment must be a regular file")
        if metadata.st_nlink != 1:
            raise OSError(
                errno.EMLINK,
                f"segment must have exactly one link, found {metadata.st_nlink}",
            )
        if metadata.st_uid != os.geteuid():
            raise OSError(errno.EPERM, "segment is not owned by the effective user")
        os.fchmod(descriptor, 0o400)
        _sync_file(descriptor)
        os.close(descriptor)
        descriptor = -1
        _sync_parent_descriptor(directory_descriptor)
    except OSError as exc:
        raise JournalIntegrityError(f"cannot seal {label}: {exc}") from exc
    finally:
        if descriptor >= 0:
            with contextlib.suppress(OSError):
                os.close(descriptor)
