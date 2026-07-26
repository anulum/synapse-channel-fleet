# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — fail-closed regular-file reads for config and trust material
"""Read operator input files without following path symlink components.

Fleet configuration JSON and trust/certificate material are security-sensitive
inputs. This module walks POSIX paths through directory descriptors with
``O_NOFOLLOW``, holds the final descriptor for validation and content, and
rechecks stable metadata after reading. Owner-only inputs additionally prove
effective-service ownership (or the equivalent Windows SID/DACL floor).
"""

from __future__ import annotations

import os
import stat
from importlib import import_module
from pathlib import Path

DEFAULT_MAX_INPUT_FILE_BYTES = 1_048_576
"""Default upper bound for one config, trust, or certificate input file."""


class UnsafeInputFileError(RuntimeError):
    """An operator input path is missing, not a regular file, or unreadable."""


def _assert_windows_owner_only_file_path(path: Path, *, label: str) -> None:
    """Use the product Core's Windows SID/DACL proof, failing closed if absent.

    Core 0.99.5 is a Linux-only diagnostic compatibility member and predates
    this Windows capability. Fleet's product dependency is exactly 0.99.13;
    the packaged capability contract records the conditional public symbol.
    """
    try:
        module = import_module("synapse_channel.core.secure_path")
        validator = module.assert_owner_only_file_path
    except (AttributeError, ModuleNotFoundError) as exc:
        raise UnsafeInputFileError(
            f"{label} owner validation is unavailable in the installed Core"
        ) from exc
    try:
        validator(path, purpose=label)
    except Exception as exc:
        raise UnsafeInputFileError(str(exc)) from exc


def _validate_permissions(metadata: os.stat_result, *, label: str, owner_only: bool) -> None:
    """Refuse group/world-accessible credential material when requested."""
    if not owner_only:
        return
    if os.name == "posix":
        if not hasattr(os, "geteuid") or metadata.st_uid != os.geteuid():
            raise UnsafeInputFileError(f"{label} is not owned by the effective service user")
    elif os.name != "nt":
        raise UnsafeInputFileError(f"{label} owner validation is unavailable on this platform")
    permissions = stat.S_IMODE(metadata.st_mode)
    if os.name == "posix" and permissions not in {0o400, 0o600}:
        raise UnsafeInputFileError(f"{label} must use mode 0400 or 0600, not {permissions:04o}")


def _open_nofollow_descriptor(path: Path) -> int:
    """Open every POSIX path component without following symlinks."""
    if os.name == "nt":
        if path.is_symlink():
            raise OSError(None, "final path is a symlink", str(path))
        return os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise OSError("full-component no-follow open is unavailable")
    directory_flags = (
        os.O_RDONLY
        | os.O_NOFOLLOW
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    descriptor = os.open(path.anchor or ".", directory_flags)
    components = path.parts[1:] if path.is_absolute() else path.parts
    try:
        for component in components:
            flags = (
                os.O_RDONLY
                | os.O_NOFOLLOW
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            next_descriptor = os.open(component, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _metadata_identity(metadata: os.stat_result) -> tuple[int, ...]:
    """Return stable descriptor metadata used to detect concurrent mutation."""
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_uid,
        stat.S_IMODE(metadata.st_mode),
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _read_regular_file(
    path: Path,
    *,
    label: str,
    max_bytes: int,
    owner_only: bool,
    require_nonempty: bool,
) -> bytes:
    """Perform one bounded descriptor read under the selected input policy."""
    if max_bytes < 1:
        raise UnsafeInputFileError(f"{label} max_bytes must be >= 1")
    try:
        descriptor = _open_nofollow_descriptor(path)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise UnsafeInputFileError(f"{label} is unavailable: {reason}") from None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise UnsafeInputFileError(f"{label} must be a regular file")
        if owner_only and os.name == "nt":
            _assert_windows_owner_only_file_path(path, label=label)
        _validate_permissions(metadata, label=label, owner_only=owner_only)
        if metadata.st_size > max_bytes:
            raise UnsafeInputFileError(f"{label} exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(descriptor, max_bytes + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        if len(raw) > max_bytes:
            raise UnsafeInputFileError(f"{label} exceeds {max_bytes} bytes")
        after = os.fstat(descriptor)
        if _metadata_identity(metadata) != _metadata_identity(after):
            raise UnsafeInputFileError(f"{label} changed while it was being read")
        if owner_only and os.name == "nt":
            try:
                _assert_windows_owner_only_file_path(path, label=label)
            except UnsafeInputFileError as exc:
                raise UnsafeInputFileError(f"{label} changed while it was being read") from exc
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise UnsafeInputFileError(f"{label} could not be read: {reason}") from None
    finally:
        os.close(descriptor)
    if require_nonempty and not raw:
        raise UnsafeInputFileError(f"{label} is empty")
    return raw


def read_regular_file_nofollow(
    path: Path,
    *,
    label: str,
    max_bytes: int = DEFAULT_MAX_INPUT_FILE_BYTES,
) -> bytes:
    """Read one regular file without following path symlink components.

    Parameters
    ----------
    path : Path
        Final path the operator configured (not a directory of secrets).
    label : str
        Bounded diagnostic name used in errors; never includes file contents.
    max_bytes : int, optional
        Hard size ceiling for the read (default 1 MiB).

    Returns
    -------
    bytes
        Exact file contents.

    Raises
    ------
    UnsafeInputFileError
        If the path is unavailable, is a symlink/FIFO/device/directory, exceeds
        ``max_bytes``, or cannot be read.
    """
    return _read_regular_file(
        path,
        label=label,
        max_bytes=max_bytes,
        owner_only=False,
        require_nonempty=False,
    )


def read_owner_only_file_nofollow(
    path: Path,
    *,
    label: str,
    max_bytes: int = DEFAULT_MAX_INPUT_FILE_BYTES,
) -> bytes:
    """Read one owner-only regular credential file without following symlinks.

    This is the credential-bearing counterpart to
    :func:`read_regular_file_nofollow`. Only exact modes ``0400`` and ``0600``
    are admitted on POSIX and the effective uid must own the descriptor. On
    Windows, Core's current-user SID/DACL proof supplies the equivalent owner
    check. Certificate and private-key contents never enter errors.
    """
    return _read_regular_file(
        path,
        label=label,
        max_bytes=max_bytes,
        owner_only=True,
        require_nonempty=True,
    )
