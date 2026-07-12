# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — hardened filesystem boundary for OTel export receipts
"""Publish and load strict owner-only OTel export receipts.

Semantic schema and digest validation stay in :mod:`synapse_fleet.otel_receipt`.
This module owns only the filesystem boundary: bounded strict JSON reads,
duplicate-key refusal, non-symlink checks, exact mode ``0600``, new-only create,
file fsync, and parent-directory fsync.
"""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import cast

from synapse_fleet.otel_receipt import (
    OtelExportReceipt,
    ReceiptIntegrityError,
    decode_export_receipt,
    validate_export_receipt,
)

MAX_RECEIPT_BYTES = 2 * 1024 * 1024
"""Maximum receipt bytes accepted by the offline verifier."""


class _DuplicateReceiptField(ValueError):
    """Internal strict-JSON signal carrying a duplicate field name."""


def write_export_receipt(path: str | Path, receipt: OtelExportReceipt) -> Path:
    """Publish ``receipt`` new-only with exact mode ``0600`` and fsync.

    Parameters
    ----------
    path : str or pathlib.Path
        New receipt path below an existing real directory.
    receipt : OtelExportReceipt
        Validated receipt.

    Returns
    -------
    pathlib.Path
        Published path.

    Raises
    ------
    OSError
        If the parent or target is unsafe, exists, or cannot be persisted.
    ReceiptIntegrityError
        If ``receipt`` violates the schema.
    """
    validate_export_receipt(receipt)
    target = preflight_export_receipt(path)
    parent = target.parent

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(target, flags, 0o600)
    created = True
    try:
        payload = json.dumps(receipt.to_dict(), indent=2, sort_keys=True).encode("utf-8") + b"\n"
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            descriptor = -1
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        mode = stat.S_IMODE(target.stat(follow_symlinks=False).st_mode)
        if mode != 0o600:
            raise OSError(f"receipt mode must be 0600, got {mode:04o}")
        directory_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        created = False
        return target
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if created:
            target.unlink(missing_ok=True)


def preflight_export_receipt(path: str | Path) -> Path:
    """Refuse an unsafe or already occupied receipt target before export.

    The final writer still uses ``O_EXCL``; this early check prevents a known
    local publication failure from occurring only after remote acceptance.

    Parameters
    ----------
    path : str or pathlib.Path
        Intended new receipt path.

    Returns
    -------
    pathlib.Path
        Validated target.

    Raises
    ------
    OSError
        If the parent is unsafe or the target is already occupied.
    """
    target = Path(path)
    parent = target.parent
    try:
        parent_metadata = parent.lstat()
    except OSError as exc:
        raise OSError(f"receipt directory is unavailable: {exc}") from None
    if parent.is_symlink() or not stat.S_ISDIR(parent_metadata.st_mode):
        raise OSError("receipt directory must be a real directory")
    try:
        target.lstat()
    except FileNotFoundError:
        return target
    except OSError as exc:
        raise OSError(f"receipt target cannot be inspected: {exc}") from None
    raise FileExistsError(f"receipt target already exists: {target}")


def read_export_receipt(path: str | Path) -> OtelExportReceipt:
    """Read and fully verify one owner-only receipt.

    Parameters
    ----------
    path : str or pathlib.Path
        Existing receipt path.

    Returns
    -------
    OtelExportReceipt
        Parsed receipt after schema and self-digest verification.

    Raises
    ------
    ReceiptIntegrityError
        If file safety, JSON, schema, or digest validation fails.
    """
    raw = _read_owner_receipt(Path(path))
    try:
        document: object = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except _DuplicateReceiptField as exc:
        raise ReceiptIntegrityError(f"receipt repeats field {str(exc)!r}") from None
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReceiptIntegrityError(f"receipt is unreadable strict JSON: {exc}") from None
    if not isinstance(document, Mapping):
        raise ReceiptIntegrityError("receipt must contain a JSON object")
    return decode_export_receipt(cast("Mapping[str, object]", document))


def _read_owner_receipt(target: Path) -> bytes:
    """Read one stable bounded receipt through a non-following descriptor."""
    try:
        metadata = target.lstat()
    except OSError as exc:
        raise ReceiptIntegrityError(f"receipt is unavailable: {exc}") from None
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise ReceiptIntegrityError("receipt must be a regular non-symlink file")
    if stat.S_IMODE(metadata.st_mode) != 0o600:
        raise ReceiptIntegrityError("receipt mode must be 0600")
    if metadata.st_size > MAX_RECEIPT_BYTES:
        raise ReceiptIntegrityError("receipt exceeds the size bound")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(target, flags)
    except OSError as exc:
        raise ReceiptIntegrityError(f"receipt is unavailable: {exc}") from None
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ReceiptIntegrityError("receipt must be a regular non-symlink file")
        if stat.S_IMODE(before.st_mode) != 0o600:
            raise ReceiptIntegrityError("receipt mode must be 0600")
        if before.st_size > MAX_RECEIPT_BYTES:
            raise ReceiptIntegrityError("receipt exceeds the size bound")
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = -1
            raw = handle.read(MAX_RECEIPT_BYTES + 1)
            after = os.fstat(handle.fileno())
        if len(raw) > MAX_RECEIPT_BYTES:
            raise ReceiptIntegrityError("receipt exceeds the size bound")
        if len(raw) != before.st_size or _file_identity(before) != _file_identity(after):
            raise ReceiptIntegrityError("receipt changed while it was read")
        return raw
    except OSError as exc:
        raise ReceiptIntegrityError(f"receipt is unreadable: {exc}") from None
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _file_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int]:
    """Return fields that expose replacement or same-size mutation."""
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build one object while refusing duplicate JSON fields."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateReceiptField(key)
        result[key] = value
    return result
