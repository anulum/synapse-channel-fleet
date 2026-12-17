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
from collections.abc import Iterator
from pathlib import Path

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_storage import (
    _replace,
    _sync_file,
    _sync_parent_descriptor,
    _write_all,
)

_DIRECTORY_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
"""Immutable platform capability used by secure directory traversal."""


def _validate_relative_leaf(name: str) -> None:
    """Require one non-special relative filesystem leaf."""
    if not name or name in {".", ".."} or "\x00" in name or Path(name).parts != (name,):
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
    missing_ok : bool, default=False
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
        if os.name == "nt":
            from synapse_fleet.journal_windows import open_directory

            return open_directory(path)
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
            # Cleanup now owns the child even if retiring its parent fails.
            previous, descriptor = descriptor, child
            os.close(previous)
        metadata = os.fstat(descriptor)
        mode = stat.S_IMODE(metadata.st_mode)
        if metadata.st_uid != os.geteuid() or mode != 0o700:
            raise JournalIntegrityError(
                f"cannot open {label}: directory must be effective-user-owned mode 0700"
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
            ) from None
        raise JournalIntegrityError(f"cannot open {label}") from None
    finally:
        if descriptor >= 0:
            closing, descriptor = descriptor, -1
            os.close(closing)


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
        if os.name == "nt":
            from synapse_fleet.journal_windows import open_subdirectory

            return open_subdirectory(parent_descriptor, name)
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
        if metadata.st_uid != os.geteuid() or mode != 0o700:
            raise JournalIntegrityError(
                f"cannot open {label}: directory must be effective-user-owned mode 0700"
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
            ) from None
        raise JournalIntegrityError(f"cannot open {label}") from None
    finally:
        if descriptor >= 0:
            closing, descriptor = descriptor, -1
            os.close(closing)


def ensure_owner_directory(path: Path, *, label: str) -> None:
    """Create an owner-only directory and fsync it plus its parent.

    Concurrent creators may publish a missing component before this caller's
    mkdir. Reopen that component without following links and verify its owner
    before preparing or traversing it.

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
        if os.name == "nt":
            from synapse_fleet.journal_windows import open_directory

            descriptor = open_directory(path, create=True)
            closing, descriptor = descriptor, -1
            os.close(closing)
            return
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
                    try:
                        os.mkdir(component, 0o700, dir_fd=descriptor)
                    except FileExistsError:
                        pass
                    os.fsync(descriptor)
                    child = os.open(component, flags, dir_fd=descriptor)
                    created = True
                metadata = os.stat(child)
                final = index == len(components) - 1
                if created or final:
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
                    closing_child, child = child, -1
                    os.close(closing_child)
                raise
            previous, descriptor = descriptor, child
            os.close(previous)
        closing, descriptor = descriptor, -1
        os.close(closing)
    except OSError:
        raise JournalIntegrityError(f"cannot prepare {label}") from None
    finally:
        if descriptor >= 0:
            closing, descriptor = descriptor, -1
            os.close(closing)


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
        if os.name == "nt":
            from synapse_fleet.journal_windows import open_subdirectory

            return open_subdirectory(parent_descriptor, name, create=True)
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
            missing_ok=True,
        )
        if opened is None:
            raise JournalIntegrityError(f"cannot open {label}: path is missing")
        return opened
    except JournalIntegrityError:
        raise
    except OSError:
        raise JournalIntegrityError(f"cannot prepare {label}") from None


def atomic_replace_bytes_at(
    directory_descriptor: int,
    filename: str,
    data: bytes,
    *,
    label: str,
    allow_open_readers: bool = False,
) -> None:
    """Atomically replace metadata beneath one already-held directory.

    ``allow_open_readers`` selects native snapshot publication with retained
    reader handles. Other metadata keeps its existing replacement semantics.
    """
    file_descriptor = -1
    temporary: str | None = None
    try:
        _validate_relative_leaf(filename)
        temporary = f".{filename}.{secrets.token_hex(16)}.tmp"
        flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | _DIRECTORY_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        )
        if os.name == "nt":
            from synapse_fleet.nt_file_ops import open_leaf_at

            file_descriptor = open_leaf_at(
                directory_descriptor,
                temporary,
                access="write",
                disposition="create",
                exclusive=True,
            )
        else:
            file_descriptor = os.open(temporary, flags, 0o600, dir_fd=directory_descriptor)
            os.fchmod(file_descriptor, 0o600)
        _write_all(file_descriptor, data)
        _sync_file(file_descriptor)
        # Never retry close on a number that another thread could already own.
        closing, file_descriptor = file_descriptor, -1
        os.close(closing)
        _replace(
            temporary,
            filename,
            directory_descriptor,
            directory_descriptor,
            allow_open_readers=allow_open_readers,
        )
        temporary = None
        _sync_parent_descriptor(directory_descriptor)
    except OSError:
        raise JournalIntegrityError(f"cannot persist {label}") from None
    finally:
        if file_descriptor >= 0:
            closing, file_descriptor = file_descriptor, -1
            with contextlib.suppress(OSError):
                os.close(closing)
        if temporary is not None:
            with contextlib.suppress(OSError):
                if os.name == "nt":
                    from synapse_fleet.nt_file_ops import remove_leaf_at

                    remove_leaf_at(directory_descriptor, temporary)
                else:
                    os.unlink(temporary, dir_fd=directory_descriptor)


def atomic_replace_bytes(
    path: Path,
    data: bytes,
    *,
    label: str,
    allow_open_readers: bool = False,
) -> None:
    """Atomically replace metadata through one held owner-directory descriptor.

    Parameters
    ----------
    path : Path
        Final metadata path in an existing directory.
    data : bytes
        Complete prevalidated bytes.
    label : str
        Bounded operator-facing object name used only in errors.
    allow_open_readers : bool, default=False
        Permit native snapshot replacement while its old generation is held.

    Raises
    ------
    JournalIntegrityError
        If temporary creation, write, fsync, replacement, or directory fsync
        fails. Unique temporary files are removed on failure.
    """
    directory_descriptor = _open_metadata_parent(path, label=label)
    try:
        atomic_replace_bytes_at(
            directory_descriptor,
            path.name,
            data,
            label=label,
            allow_open_readers=allow_open_readers,
        )
    finally:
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
    except OSError:
        raise JournalIntegrityError(f"cannot rename {label}") from None


def durable_rename(source: Path, destination: Path, *, label: str) -> None:
    """Rename one file and fsync every affected directory.

    Parameters
    ----------
    source : Path
        Existing path to rename, on the same filesystem as ``destination``.
    destination : Path
        Final path the source takes.
    label : str
        Bounded object name used only in errors.

    Raises
    ------
    JournalIntegrityError
        If replacement or directory fsync fails.
    """
    with _held_owner_parent(source, label=label) as source_parent:
        if source.parent == destination.parent:
            durable_rename_at(
                source_parent, source.name, source_parent, destination.name, label=label
            )
        else:
            with _held_owner_parent(destination, label=label) as destination_parent:
                durable_rename_at(
                    source_parent,
                    source.name,
                    destination_parent,
                    destination.name,
                    label=label,
                )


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
        if os.name == "nt":
            from synapse_fleet.nt_file_ops import remove_leaf_at

            remove_leaf_at(directory_descriptor, filename)
        else:
            os.unlink(filename, dir_fd=directory_descriptor)
        _sync_parent_descriptor(directory_descriptor)
    except FileNotFoundError:
        if not missing_ok:
            raise JournalIntegrityError(f"cannot remove {label}: path is missing") from None
    except OSError:
        raise JournalIntegrityError(f"cannot remove {label}") from None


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
        if os.name == "nt":
            from synapse_fleet.nt_file_ops import remove_leaf_at

            remove_leaf_at(parent_descriptor, name, directory=True)
        else:
            os.rmdir(name, dir_fd=parent_descriptor)
        _sync_parent_descriptor(parent_descriptor)
    except FileNotFoundError:
        if not missing_ok:
            raise JournalIntegrityError(f"cannot remove {label}: path is missing") from None
    except OSError:
        raise JournalIntegrityError(f"cannot remove {label}") from None


def durable_unlink(path: Path, *, label: str, missing_ok: bool = False) -> None:
    """Remove one file and fsync its directory.

    Parameters
    ----------
    path : Path
        File to remove.
    label : str
        Bounded object name used only in errors.
    missing_ok : bool, default=False
        Treat an already absent path as complete.

    Raises
    ------
    JournalIntegrityError
        If removal or directory fsync fails.
    """
    parent = open_owner_directory_nofollow(
        path.parent, label=f"{label} directory", missing_ok=missing_ok
    )
    if parent is None:
        return
    try:
        durable_unlink_at(parent, path.name, label=label, missing_ok=missing_ok)
    finally:
        try:
            os.close(parent)
        except OSError:
            raise JournalIntegrityError(f"cannot close {label} directory") from None


def durable_rmdir(path: Path, *, label: str, missing_ok: bool = False) -> None:
    """Remove one empty directory and fsync its parent.

    Parameters
    ----------
    path : Path
        Empty directory to remove.
    label : str
        Bounded object name used only in errors.
    missing_ok : bool, default=False
        Treat an already absent directory as complete.

    Raises
    ------
    JournalIntegrityError
        If removal or parent-directory fsync fails.
    """
    parent = open_owner_directory_nofollow(
        path.parent, label=f"{label} directory", missing_ok=missing_ok
    )
    if parent is None:
        return
    try:
        durable_rmdir_at(parent, path.name, label=label, missing_ok=missing_ok)
    finally:
        try:
            os.close(parent)
        except OSError:
            raise JournalIntegrityError(f"cannot close {label} directory") from None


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
    with _held_owner_parent(path, label=label) as parent:
        seal_read_only_at(parent, path.name, label=label)


def seal_read_only_at(directory_descriptor: int, filename: str, *, label: str) -> None:
    """Seal one regular owner-only leaf beneath a held directory."""
    descriptor = -1
    try:
        _validate_relative_leaf(filename)
        if os.name == "nt":
            from synapse_fleet.nt_file_ops import seal_leaf_at

            seal_leaf_at(directory_descriptor, filename)
            _sync_parent_descriptor(directory_descriptor)
            return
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
        closing, descriptor = descriptor, -1
        os.close(closing)
        _sync_parent_descriptor(directory_descriptor)
    except OSError:
        raise JournalIntegrityError(f"cannot seal {label}") from None
    finally:
        if descriptor >= 0:
            closing, descriptor = descriptor, -1
            with contextlib.suppress(OSError):
                os.close(closing)


def _open_metadata_parent(path: Path, *, label: str) -> int:
    """Require a held parent for metadata publication and mutation."""
    descriptor = open_owner_directory_nofollow(
        path.parent, label=f"{label} directory", missing_ok=True
    )
    if descriptor is None:
        raise JournalIntegrityError(f"cannot open {label} directory: path is missing")
    return descriptor


@contextlib.contextmanager
def _held_owner_parent(path: Path, *, label: str) -> Iterator[int]:
    """Retain an owner-only parent throughout one path-based metadata mutation."""
    descriptor = _open_metadata_parent(path, label=label)
    try:
        yield descriptor
    finally:
        try:
            os.close(descriptor)
        except OSError:
            raise JournalIntegrityError(f"cannot close {label} directory") from None
