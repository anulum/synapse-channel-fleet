# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — bounded receipt files and Core Merkle commitment schema
"""Read strict audit-receipt JSON and validate its Merkle commitment fields."""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TypeGuard

from synapse_fleet.journal_codec import JournalIntegrityError

MAX_AUDIT_RECEIPT_BYTES = 1_048_576
"""Maximum accepted source or mirror receipt size."""

AUDIT_RECEIPT_SCHEMA_VERSION = 1
"""Schema version for Fleet source, mirror, and equality receipts."""

MIRROR_RECEIPT_KIND = "synapse-fleet-peer-mirror-merkle"
"""Receipt discriminator for a Fleet peer-mirror commitment."""

SOURCE_RECEIPT_KIND = "synapse-fleet-source-hub-merkle"
"""Receipt discriminator for a source hub-database commitment."""

_MERKLE_FIELDS = frozenset({"root", "tree_size", "first_seq", "last_seq", "through_seq"})
_AUDIT_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


@dataclass(frozen=True)
class AuditCommitment:
    """Validated fields that define one Core-compatible committed log state.

    Attributes
    ----------
    root : str
        RFC 6962 root in lowercase hexadecimal.
    tree_size : int
        Number of committed events.
    first_seq, last_seq : int
        Inclusive event-sequence bounds, or zero for an empty tree.
    through_seq : int
        Requested prefix boundary; zero denotes the complete current log.
    """

    root: str
    tree_size: int
    first_seq: int
    last_seq: int
    through_seq: int


def valid_audit_identifier(value: object) -> TypeGuard[str]:
    """Return whether ``value`` is a bounded filesystem-safe identifier.

    Parameters
    ----------
    value : object
        Candidate source or peer identifier.

    Returns
    -------
    bool
        ``True`` only for a non-empty safe identifier of at most 128 characters.
    """
    return isinstance(value, str) and _AUDIT_IDENTIFIER.fullmatch(value) is not None


def _reject_json_constant(value: str) -> None:
    """Reject non-standard JSON numbers such as NaN and Infinity."""
    raise ValueError(f"non-finite JSON constant {value!r}")


def _strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build one JSON object while rejecting duplicate keys."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def read_audit_receipt(path: str | Path, *, label: str) -> dict[str, object]:
    """Read one bounded, stable, strict-JSON receipt from a regular file.

    Parameters
    ----------
    path : str or pathlib.Path
        Receipt file transferred from a source or mirror machine.
    label : str
        Operator-facing role included in refusal messages.

    Returns
    -------
    dict[str, object]
        Strictly decoded top-level JSON object.

    Raises
    ------
    JournalIntegrityError
        If the path is absent, non-regular, oversized, unstable while read,
        non-UTF-8, or not strict JSON.
    """
    receipt_path = Path(path)
    try:
        before = receipt_path.lstat()
    except OSError as exc:
        raise JournalIntegrityError(
            f"cannot inspect {label} receipt {receipt_path}: {exc}"
        ) from exc
    if not stat.S_ISREG(before.st_mode):
        raise JournalIntegrityError(f"{label} receipt must be a regular file: {receipt_path}")
    if before.st_size > MAX_AUDIT_RECEIPT_BYTES:
        raise JournalIntegrityError(
            f"{label} receipt exceeds {MAX_AUDIT_RECEIPT_BYTES} bytes: {receipt_path}"
        )
    try:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(receipt_path, flags)
        with os.fdopen(descriptor, "rb") as handle:
            opened = os.fstat(handle.fileno())
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise JournalIntegrityError(f"{label} receipt changed before it could be read")
            raw = handle.read(MAX_AUDIT_RECEIPT_BYTES + 1)
            after = os.fstat(handle.fileno())
    except OSError as exc:
        raise JournalIntegrityError(f"cannot read {label} receipt {receipt_path}: {exc}") from exc
    if len(raw) > MAX_AUDIT_RECEIPT_BYTES:
        raise JournalIntegrityError(
            f"{label} receipt exceeds {MAX_AUDIT_RECEIPT_BYTES} bytes: {receipt_path}"
        )
    if (opened.st_size, opened.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise JournalIntegrityError(f"{label} receipt changed while it was being read")
    try:
        decoded: object = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_strict_object,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise JournalIntegrityError(f"{label} receipt is not strict JSON: {exc}") from exc
    if not isinstance(decoded, dict):
        raise JournalIntegrityError(f"{label} receipt must be a JSON object")
    return decoded


def _non_negative_int(value: object, *, field: str, label: str) -> int:
    """Return one exact non-negative integer or refuse the commitment."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise JournalIntegrityError(
            f"{label} receipt Merkle field {field!r} must be a non-negative integer"
        )
    return value


def extract_audit_commitment(
    receipt: Mapping[str, object],
    *,
    label: str,
) -> AuditCommitment:
    """Validate and return the Core-compatible commitment in ``receipt``.

    Parameters
    ----------
    receipt : collections.abc.Mapping[str, object]
        Parsed source or mirror receipt.
    label : str
        Operator-facing role included in refusal messages.

    Returns
    -------
    AuditCommitment
        Exact root, size, sequence bounds, and query boundary.

    Raises
    ------
    JournalIntegrityError
        If the commitment is absent, malformed, or internally inconsistent.
    """
    verification = receipt.get("verification")
    if not isinstance(verification, Mapping):
        raise JournalIntegrityError(f"{label} receipt has no verification object")
    value = verification.get("merkle")
    if not isinstance(value, Mapping):
        raise JournalIntegrityError(f"{label} receipt has no Merkle commitment")
    if not _MERKLE_FIELDS.issubset(value):
        missing = ", ".join(sorted(_MERKLE_FIELDS - value.keys()))
        raise JournalIntegrityError(f"{label} receipt Merkle commitment is missing: {missing}")
    root = value.get("root")
    if not isinstance(root, str) or len(root) != 64 or root != root.lower():
        raise JournalIntegrityError(
            f"{label} receipt Merkle field 'root' must be 64 lowercase hexadecimal characters"
        )
    try:
        bytes.fromhex(root)
    except ValueError as exc:
        raise JournalIntegrityError(
            f"{label} receipt Merkle field 'root' must be 64 lowercase hexadecimal characters"
        ) from exc
    tree_size = _non_negative_int(value.get("tree_size"), field="tree_size", label=label)
    first_seq = _non_negative_int(value.get("first_seq"), field="first_seq", label=label)
    last_seq = _non_negative_int(value.get("last_seq"), field="last_seq", label=label)
    through_seq = _non_negative_int(value.get("through_seq"), field="through_seq", label=label)
    if tree_size == 0:
        if first_seq != 0 or last_seq != 0:
            raise JournalIntegrityError(
                f"{label} receipt empty Merkle commitment requires zero sequence bounds"
            )
    elif first_seq == 0 or last_seq < first_seq or tree_size > last_seq - first_seq + 1:
        raise JournalIntegrityError(
            f"{label} receipt non-empty Merkle commitment has invalid sequence bounds"
        )
    if through_seq and through_seq < last_seq:
        raise JournalIntegrityError(
            f"{label} receipt Merkle through_seq precedes its committed last_seq"
        )
    return AuditCommitment(
        root=root,
        tree_size=tree_size,
        first_seq=first_seq,
        last_seq=last_seq,
        through_seq=through_seq,
    )
