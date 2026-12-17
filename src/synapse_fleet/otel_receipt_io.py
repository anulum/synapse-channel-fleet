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
duplicate-key refusal, non-symlink checks, owner-only permissions, new-only
create, file fsync, and parent-directory fsync. Windows uses protected owner
DACLs and retained native handles in place of POSIX mode and directory calls.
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
    """Publish ``receipt`` new-only with owner-only permissions and fsync.

    Parameters
    ----------
    path : str | Path
        New receipt path below an existing real directory.
    receipt : OtelExportReceipt
        Validated receipt.

    Returns
    -------
    Path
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
    if os.name == "nt":
        from synapse_fleet.otel_receipt_windows import write_receipt

        payload = json.dumps(receipt.to_dict(), indent=2, sort_keys=True).encode("utf-8") + b"\n"
        write_receipt(target, payload)
        return target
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
    path : str | Path
        Intended new receipt path.

    Returns
    -------
    Path
        Validated target.

    Raises
    ------
    OSError
        If the parent is unsafe or the target is already occupied.
    FileExistsError
        If the receipt target already exists.
    """
    target = Path(path)
    parent = target.parent
    try:
        parent_metadata = parent.lstat()
    except OSError:
        raise OSError("receipt directory is unavailable") from None
    if parent.is_symlink() or not stat.S_ISDIR(parent_metadata.st_mode):
        raise OSError("receipt directory must be a real directory")
    try:
        target.lstat()
    except FileNotFoundError:
        if os.name == "nt":
            from synapse_fleet.otel_receipt_windows import preflight_receipt

            preflight_receipt(target)
        return target
    except OSError:
        raise OSError("receipt target cannot be inspected") from None
    raise FileExistsError(f"receipt target already exists: {target}")


def read_export_receipt(path: str | Path) -> OtelExportReceipt:
    """Read and fully verify one owner-only receipt.

    Parameters
    ----------
    path : str | Path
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
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ReceiptIntegrityError("receipt is unreadable strict JSON") from None
    if not isinstance(document, Mapping):
        raise ReceiptIntegrityError("receipt must contain a JSON object")
    return decode_export_receipt(cast("Mapping[str, object]", document))


def _read_owner_receipt(target: Path) -> bytes:
    """Read a stable bounded owner-only receipt without following any path component."""
    from synapse_fleet.safe_input_files import (
        UnsafeInputFileError,
        read_owner_only_file_nofollow,
    )

    try:
        return read_owner_only_file_nofollow(
            target,
            label="receipt",
            max_bytes=MAX_RECEIPT_BYTES,
            expected_posix_mode=0o600,
            require_single_link=True,
        )
    except UnsafeInputFileError as exc:
        raise ReceiptIntegrityError(str(exc)) from None


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build one object while refusing duplicate JSON fields."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateReceiptField(key)
        result[key] = value
    return result
