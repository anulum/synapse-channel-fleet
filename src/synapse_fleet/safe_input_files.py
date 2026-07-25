# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — fail-closed regular-file reads for config and trust material
"""Read operator input files without following final symlinks.

Fleet configuration JSON and trust/certificate material are security-sensitive
inputs. :class:`~synapse_fleet.token_source.TokenFileSource` already refuses
symlinks and non-regular files; this module applies the same final-path
discipline to the remaining config and trust loaders (FLEET-H-NEW-09).
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

DEFAULT_MAX_INPUT_FILE_BYTES = 1_048_576
"""Default upper bound for one config, trust, or certificate input file."""


class UnsafeInputFileError(RuntimeError):
    """An operator input path is missing, not a regular file, or unreadable."""


def _validate_permissions(metadata: os.stat_result, *, label: str, owner_only: bool) -> None:
    """Refuse group/world-accessible credential material when requested."""
    if not owner_only:
        return
    permissions = stat.S_IMODE(metadata.st_mode)
    if permissions not in {0o400, 0o600}:
        raise UnsafeInputFileError(f"{label} must use mode 0400 or 0600, not {permissions:04o}")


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
    # lstat first so FIFOs/devices/directories fail closed without blocking open().
    try:
        link_meta = os.lstat(path)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise UnsafeInputFileError(f"{label} is unavailable: {reason}") from None
    if stat.S_ISLNK(link_meta.st_mode):
        raise UnsafeInputFileError(f"{label} is unavailable: final path is a symlink")
    if not stat.S_ISREG(link_meta.st_mode):
        raise UnsafeInputFileError(f"{label} must be a regular file")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise UnsafeInputFileError(f"{label} is unavailable: {reason}") from None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise UnsafeInputFileError(f"{label} must be a regular file")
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
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise UnsafeInputFileError(f"{label} could not be read: {reason}") from None
    finally:
        os.close(descriptor)
    if len(raw) > max_bytes:
        raise UnsafeInputFileError(f"{label} exceeds {max_bytes} bytes")
    if require_nonempty and not raw:
        raise UnsafeInputFileError(f"{label} is empty")
    return raw


def read_regular_file_nofollow(
    path: Path,
    *,
    label: str,
    max_bytes: int = DEFAULT_MAX_INPUT_FILE_BYTES,
) -> bytes:
    """Read one regular file without following its final symlink component.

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
    are admitted; certificate and private-key contents never enter errors.
    """
    return _read_regular_file(
        path,
        label=label,
        max_bytes=max_bytes,
        owner_only=True,
        require_nonempty=True,
    )
