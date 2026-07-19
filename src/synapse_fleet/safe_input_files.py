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
    return raw
