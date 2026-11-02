# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub partition-drill evidence file boundary
"""Read and publish partition evidence without unsafe path or JSON behaviour."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from dependency_evidence_io import MAX_EVIDENCE_BYTES, EvidenceError
else:
    from dependency_evidence_io import MAX_EVIDENCE_BYTES, EvidenceError


class PartitionEvidenceError(EvidenceError):
    """A partition receipt is unsafe, malformed, or insufficient."""


def read_regular_bytes(path: str | Path) -> bytes:
    """Read one stable, bounded, non-symlink regular file.

    Parameters
    ----------
    path : str | pathlib.Path
        Evidence path to open without following its final component.

    Returns
    -------
    bytes
        Exact stable file bytes.

    Raises
    ------
    PartitionEvidenceError
        If the path is not a regular file, exceeds the evidence ceiling, or
        changes before or during the read.
    OSError
        If the path or descriptor cannot be inspected or read.
    """
    evidence_path = Path(path)
    before = evidence_path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise PartitionEvidenceError(f"evidence must be a regular file: {evidence_path}")
    if before.st_size > MAX_EVIDENCE_BYTES:
        raise PartitionEvidenceError(
            f"evidence exceeds {MAX_EVIDENCE_BYTES} bytes: {evidence_path}"
        )
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(evidence_path, flags)
    with os.fdopen(descriptor, "rb") as handle:
        opened = os.fstat(handle.fileno())
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise PartitionEvidenceError("evidence changed before it could be read")
        raw = handle.read(MAX_EVIDENCE_BYTES + 1)
        after = os.fstat(handle.fileno())
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise PartitionEvidenceError(
            f"evidence exceeds {MAX_EVIDENCE_BYTES} bytes: {evidence_path}"
        )
    if (opened.st_size, opened.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise PartitionEvidenceError("evidence changed while it was being read")
    return raw


def read_output(path: str | Path) -> str:
    """Read one bounded UTF-8 command-output file.

    Parameters
    ----------
    path : str | pathlib.Path
        Command-output evidence path.

    Returns
    -------
    str
        Decoded output with surrounding whitespace removed.

    Raises
    ------
    PartitionEvidenceError
        If the file is not stable evidence or is not UTF-8.
    """
    try:
        return read_regular_bytes(path).decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise PartitionEvidenceError("command evidence is not UTF-8") from exc


def sha256_file(path: str | Path) -> str:
    """Return the SHA-256 digest of one stable evidence file.

    Parameters
    ----------
    path : str | pathlib.Path
        Evidence path.

    Returns
    -------
    str
        Lower-case hexadecimal SHA-256 digest.
    """
    return hashlib.sha256(read_regular_bytes(path)).hexdigest()


def publish_json(path: str | Path, document: Mapping[str, object]) -> None:
    """Publish strict JSON mode 0600 without replacing a raced target.

    The document is fsynced in a same-directory temporary inode and then
    hard-linked to the final name. A pre-existing or concurrently created
    target is refused; no symlink or replace operation can redirect it.

    Parameters
    ----------
    path : str | pathlib.Path
        New output path beneath an existing real directory.
    document : collections.abc.Mapping[str, object]
        Strict-JSON-shaped receipt or verdict.

    Raises
    ------
    PartitionEvidenceError
        If the parent or output boundary is unsafe, the document is not strict
        JSON, or another writer wins the output race.
    OSError
        If durable creation or directory synchronisation fails.
    """
    target = Path(path)
    parent = target.parent
    parent_mode = parent.lstat().st_mode
    if not stat.S_ISDIR(parent_mode) or parent.is_symlink():
        raise PartitionEvidenceError(f"output parent must be a real directory: {parent}")
    if target.exists() or target.is_symlink():
        raise PartitionEvidenceError(f"output path must not already exist: {target}")
    try:
        encoded = (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode(
            "utf-8"
        )
    except (TypeError, ValueError) as exc:
        raise PartitionEvidenceError(f"verdict cannot be encoded: {exc}") from exc
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, target, follow_symlinks=False)
        directory_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except FileExistsError:
        raise PartitionEvidenceError(f"output path was created concurrently: {target}") from None
    finally:
        temporary.unlink(missing_ok=True)
