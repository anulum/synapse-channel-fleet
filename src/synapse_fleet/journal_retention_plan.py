# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — durable journal-prune transaction plan
"""Persist enough intent to roll back or finish an interrupted prune."""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn, cast

from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    atomic_replace_bytes_at,
    ensure_owner_directory,
    open_owner_directory_nofollow,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_filesystem import stat_at
from synapse_fleet.json_bounds import bounded_json_text, check_json_value_depth
from synapse_fleet.peer_identity import PEER_ID_PATTERN
from synapse_fleet.safe_input_files import (
    UnsafeInputFileError,
    read_owner_only_file_at,
)

PRUNE_PLAN_FILE_NAME = "prune-plan-v1.json"
"""Transaction-plan filename inside one peer segment directory."""

PRUNE_QUARANTINE_DIRECTORY = ".prune-quarantine-v1"
"""Fixed same-filesystem quarantine used while a prune is in flight."""

MAX_PRUNE_PLAN_BYTES = 1_048_576
"""Maximum accepted durable prune-plan representation."""

MAX_PRUNE_PLAN_FILENAMES = 4_096
"""Maximum segment filenames admitted by one prune transaction."""

_PLAN_VERSION = 1
_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
_SEGMENT_NAME_PATTERN = re.compile(r"[0-9]{20}-[0-9]{20}-[0-9]{20}-[0-9a-f]{16}\.jsonl")
_PLAN_FIELDS = frozenset(
    {
        "version",
        "peer_id",
        "source_manifest_sha256",
        "target_manifest_sha256",
        "filenames",
    }
)
_ENVELOPE_FIELDS = frozenset({"plan", "sha256"})


class _DuplicateField(ValueError):
    """Internal signal carrying one duplicate JSON field."""


def _object_without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build one JSON object while rejecting duplicate keys."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateField(key)
        result[key] = value
    return result


def _reject_constant(value: str) -> NoReturn:
    """Reject NaN and infinity spellings outside strict JSON."""
    raise ValueError(f"non-finite JSON constant {value!r}")


def _canonical_bytes(value: object) -> bytes:
    """Return deterministic strict JSON bytes for prune metadata."""
    try:
        check_json_value_depth(value)
        rendered = json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (RecursionError, TypeError, ValueError):
        raise JournalIntegrityError("journal prune plan is not strict JSON") from None
    return rendered.encode("ascii")


def _sha256(data: bytes) -> str:
    """Return one lowercase SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def _digest(value: object, label: str) -> str:
    """Return one exact lowercase SHA-256 digest."""
    if not isinstance(value, str) or _SHA256_PATTERN.fullmatch(value) is None:
        raise JournalIntegrityError(f"{label} must be a lowercase SHA-256 digest")
    return value


@dataclass(frozen=True)
class PrunePlan:
    """One recoverable source-manifest to target-manifest transition."""

    peer_id: str
    source_manifest_sha256: str
    target_manifest_sha256: str
    filenames: tuple[str, ...]

    def __post_init__(self) -> None:
        """Validate identity, distinct manifests, and canonical file order."""
        if not isinstance(self.peer_id, str) or PEER_ID_PATTERN.fullmatch(self.peer_id) is None:
            raise JournalIntegrityError("journal prune plan peer_id is invalid")
        source = _digest(self.source_manifest_sha256, "source manifest sha256")
        target = _digest(self.target_manifest_sha256, "target manifest sha256")
        if source == target:
            raise JournalIntegrityError("journal prune source and target manifests must differ")
        if not isinstance(self.filenames, tuple) or not self.filenames:
            raise JournalIntegrityError("journal prune filenames must be a non-empty tuple")
        if len(self.filenames) > MAX_PRUNE_PLAN_FILENAMES:
            raise JournalIntegrityError(
                f"journal prune filenames must contain at most {MAX_PRUNE_PLAN_FILENAMES} entries"
            )
        if any(
            not isinstance(filename, str) or _SEGMENT_NAME_PATTERN.fullmatch(filename) is None
            for filename in self.filenames
        ):
            raise JournalIntegrityError("journal prune filename is not canonical")
        if len(set(self.filenames)) != len(self.filenames):
            raise JournalIntegrityError("journal prune filenames must be unique")
        if self.filenames != tuple(sorted(self.filenames)):
            raise JournalIntegrityError("journal prune filenames must be in canonical order")

    @classmethod
    def create(
        cls,
        *,
        peer_id: str,
        source_manifest: bytes,
        target_manifest: bytes,
        filenames: tuple[str, ...],
    ) -> PrunePlan:
        """Build a plan from exact persisted manifest representations."""
        return cls(
            peer_id=peer_id,
            source_manifest_sha256=_sha256(source_manifest),
            target_manifest_sha256=_sha256(target_manifest),
            filenames=filenames,
        )

    def to_dict(self) -> dict[str, object]:
        """Return the strict version-one plan mapping."""
        return {
            "version": _PLAN_VERSION,
            "peer_id": self.peer_id,
            "source_manifest_sha256": self.source_manifest_sha256,
            "target_manifest_sha256": self.target_manifest_sha256,
            "filenames": list(self.filenames),
        }

    def to_bytes(self) -> bytes:
        """Return one checksummed canonical JSON plan."""
        body = self.to_dict()
        return _canonical_bytes({"plan": body, "sha256": _sha256(_canonical_bytes(body))}) + b"\n"


def decode_prune_plan(raw: bytes) -> PrunePlan:
    """Decode and self-verify one strict version-one prune plan."""
    try:
        decoded: object = json.loads(
            bounded_json_text(raw),
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_constant,
        )
    except _DuplicateField as exc:
        raise JournalIntegrityError(f"journal prune plan repeats field {exc.args[0]!r}") from None
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
        raise JournalIntegrityError("journal prune plan is invalid JSON") from None
    if not isinstance(decoded, dict) or set(decoded) != _ENVELOPE_FIELDS:
        raise JournalIntegrityError("journal prune plan envelope fields are invalid")
    envelope = cast("dict[str, object]", decoded)
    body = envelope["plan"]
    if not isinstance(body, dict) or set(body) != _PLAN_FIELDS:
        raise JournalIntegrityError("journal prune plan fields are invalid")
    if _digest(envelope["sha256"], "journal prune plan sha256") != _sha256(_canonical_bytes(body)):
        raise JournalIntegrityError("journal prune plan checksum does not match its content")
    plan = cast("dict[str, object]", body)
    version = plan["version"]
    if isinstance(version, bool) or not isinstance(version, int) or version != _PLAN_VERSION:
        raise JournalIntegrityError("unsupported journal prune plan version")
    filenames = plan["filenames"]
    if not isinstance(filenames, list):
        raise JournalIntegrityError("journal prune plan filenames must be a list")
    return PrunePlan(
        peer_id=cast("str", plan["peer_id"]),
        source_manifest_sha256=_digest(plan["source_manifest_sha256"], "source manifest sha256"),
        target_manifest_sha256=_digest(plan["target_manifest_sha256"], "target manifest sha256"),
        filenames=tuple(cast("list[str]", filenames)),
    )


def prune_plan_path(segment_dir: Path) -> Path:
    """Return the canonical prune-plan path for one peer."""
    return segment_dir / PRUNE_PLAN_FILE_NAME


def prune_quarantine_path(segment_dir: Path) -> Path:
    """Return the fixed same-filesystem prune quarantine path."""
    return segment_dir / PRUNE_QUARANTINE_DIRECTORY


def load_prune_plan(segment_dir: Path) -> PrunePlan | None:
    """Load an owner-only plan or return ``None`` when no prune is active."""
    directory_descriptor = open_owner_directory_nofollow(
        segment_dir,
        label="journal prune-plan directory",
        missing_ok=True,
    )
    if directory_descriptor is None:
        return None
    try:
        return load_prune_plan_at(directory_descriptor)
    finally:
        os.close(directory_descriptor)


def load_prune_plan_at(directory_descriptor: int) -> PrunePlan | None:
    """Read one prune plan beneath an already validated segment directory."""
    try:
        stat_at(directory_descriptor, PRUNE_PLAN_FILE_NAME)
        raw = read_owner_only_file_at(
            directory_descriptor,
            PRUNE_PLAN_FILE_NAME,
            label="journal prune plan",
            max_bytes=MAX_PRUNE_PLAN_BYTES,
            expected_posix_mode=0o600,
            require_single_link=True,
        )
    except FileNotFoundError:
        return None
    except UnsafeInputFileError as exc:
        raise JournalIntegrityError(f"journal prune plan is unreadable: {exc}") from exc
    except OSError:
        raise JournalIntegrityError("journal prune plan is unreadable") from None
    return decode_prune_plan(raw)


def write_prune_plan(segment_dir: Path, plan: PrunePlan) -> Path:
    """Create one owner-only durable plan without replacing unfinished work."""
    ensure_owner_directory(segment_dir, label=f"segment directory for {plan.peer_id!r}")
    path = prune_plan_path(segment_dir)
    if path.exists():
        raise JournalIntegrityError(f"unfinished journal prune plan exists for {plan.peer_id!r}")
    atomic_replace_bytes(path, plan.to_bytes(), label=f"journal prune plan for {plan.peer_id!r}")
    return path


def write_prune_plan_at(directory_descriptor: int, plan: PrunePlan) -> None:
    """Persist one new prune plan beneath a held owner segment directory."""
    try:
        stat_at(directory_descriptor, PRUNE_PLAN_FILE_NAME)
    except FileNotFoundError:
        pass
    else:
        raise JournalIntegrityError(f"unfinished journal prune plan exists for {plan.peer_id!r}")
    atomic_replace_bytes_at(
        directory_descriptor,
        PRUNE_PLAN_FILE_NAME,
        plan.to_bytes(),
        label=f"journal prune plan for {plan.peer_id!r}",
    )
