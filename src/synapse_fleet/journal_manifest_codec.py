# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict segment-manifest envelope codec
"""Encode canonical JSON and reject ambiguous manifest envelopes."""

from __future__ import annotations

import hashlib
import json
from typing import NoReturn, cast

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.json_bounds import bounded_json_text, check_json_value_depth

_ENVELOPE_FIELDS = frozenset({"manifest", "sha256"})


class _DuplicateField(ValueError):
    """Internal signal carrying one duplicate JSON key."""


def _object_without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build one JSON object while rejecting duplicate keys."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateField(key)
        result[key] = value
    return result


def _reject_constant(value: str) -> NoReturn:
    """Reject non-standard JSON constants."""
    raise ValueError(f"non-finite JSON constant {value!r}")


def canonical_json_bytes(value: object) -> bytes:
    """Return deterministic strict JSON bytes.

    Parameters
    ----------
    value : object
        JSON-compatible value.

    Returns
    -------
    bytes
        ASCII JSON with sorted keys and no insignificant whitespace.

    Raises
    ------
    JournalIntegrityError
        If the value is recursive, non-finite, or not JSON-compatible.
    """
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
        raise JournalIntegrityError("segment manifest is not strict JSON") from None
    return rendered.encode("ascii")


def sha256_hex(data: bytes) -> str:
    """Return one lowercase SHA-256 digest.

    Parameters
    ----------
    data : bytes
        Exact representation to hash.

    Returns
    -------
    str
        Lowercase hexadecimal digest of the supplied bytes.
    """
    return hashlib.sha256(data).hexdigest()


def encode_manifest_envelope(body: dict[str, object]) -> bytes:
    """Return one checksummed canonical manifest envelope.

    Parameters
    ----------
    body : dict[str, object]
        JSON-compatible manifest fields; schema validation belongs to the model.

    Returns
    -------
    bytes
        Canonical manifest and its checksum, terminated by a newline.

    Raises
    ------
    JournalIntegrityError
        If the body is recursive, non-finite or not JSON-compatible.
    """
    body_bytes = canonical_json_bytes(body)
    return canonical_json_bytes({"manifest": body, "sha256": sha256_hex(body_bytes)}) + b"\n"


def decode_manifest_envelope(raw: bytes) -> dict[str, object]:
    """Decode and checksum-verify one strict manifest envelope.

    Parameters
    ----------
    raw : bytes
        Exact persisted envelope bytes.

    Returns
    -------
    dict[str, object]
        Manifest body; schema validation remains with the data model.

    Raises
    ------
    JournalIntegrityError
        If JSON is ambiguous or malformed, envelope fields differ, the body
        is not an object, or its checksum does not match.
    """
    try:
        decoded: object = json.loads(
            bounded_json_text(raw),
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_constant,
        )
    except _DuplicateField as exc:
        raise JournalIntegrityError(f"segment manifest repeats field {exc.args[0]!r}") from None
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
        raise JournalIntegrityError("segment manifest is invalid JSON") from None
    if not isinstance(decoded, dict) or set(decoded) != _ENVELOPE_FIELDS:
        raise JournalIntegrityError("segment manifest envelope fields are invalid")
    envelope = cast("dict[str, object]", decoded)
    body = envelope["manifest"]
    digest = envelope["sha256"]
    if not isinstance(body, dict):
        raise JournalIntegrityError("segment manifest body must be an object")
    if not isinstance(digest, str) or digest != sha256_hex(canonical_json_bytes(body)):
        raise JournalIntegrityError("segment manifest checksum does not match its content")
    return cast("dict[str, object]", body)
