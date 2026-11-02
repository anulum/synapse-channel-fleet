# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — bounded stable strict-JSON evidence input
"""Read cross-hub evidence without following symlinks or accepting unstable JSON."""

from __future__ import annotations

import json
import math
import os
import stat
from pathlib import Path

MAX_EVIDENCE_BYTES = 1_048_576
"""Maximum accepted event-query or causality JSON size."""


class EvidenceError(ValueError):
    """A cross-hub evidence document is unsafe, malformed, or insufficient."""


def _reject_constant(value: str) -> None:
    """Reject non-standard JSON constants."""
    raise EvidenceError(f"non-finite JSON constant {value!r}")


def _finite_float(value: str) -> float:
    """Decode one finite JSON float, including exponent-overflow refusal."""
    decoded = float(value)
    if not math.isfinite(decoded):
        raise EvidenceError(f"non-finite JSON number {value!r}")
    return decoded


def _strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build an object while rejecting duplicate JSON keys."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def read_document(path: str | Path) -> dict[str, object]:
    """Read one bounded, stable, regular-file strict JSON object."""
    evidence_path = Path(path)
    before = evidence_path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise EvidenceError(f"evidence must be a regular file: {evidence_path}")
    if before.st_size > MAX_EVIDENCE_BYTES:
        raise EvidenceError(f"evidence exceeds {MAX_EVIDENCE_BYTES} bytes: {evidence_path}")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(evidence_path, flags)
    with os.fdopen(descriptor, "rb") as handle:
        opened = os.fstat(handle.fileno())
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise EvidenceError("evidence changed before it could be read")
        raw = handle.read(MAX_EVIDENCE_BYTES + 1)
        after = os.fstat(handle.fileno())
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise EvidenceError(f"evidence exceeds {MAX_EVIDENCE_BYTES} bytes: {evidence_path}")
    if (opened.st_size, opened.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise EvidenceError("evidence changed while it was being read")
    try:
        decoded: object = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_strict_object,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"evidence is not strict JSON: {exc}") from exc
    if not isinstance(decoded, dict):
        raise EvidenceError("evidence must be a JSON object")
    return decoded
