# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — offline commercial licence verification
"""Verify a signed Fleet licence locally before commercial runtime use."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import os
import stat
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from synapse_fleet.safe_input_files import UnsafeInputFileError, read_owner_only_file_nofollow

LICENCE_SCHEMA_VERSION = 1
"""Current signed licence-file schema version."""

LICENCE_SIGNATURE_VERSION = 1
"""Current signature-envelope version."""

LICENCE_TRUST_VERSION = 1
"""Current licence-signing trust-store version."""

LICENCE_PRODUCT = "synapse-channel-fleet"
"""Product identifier bound into every accepted licence."""

LICENCE_SIGNATURE_ALGORITHM = "ed25519"
"""Only accepted licence-signature algorithm."""

LICENCE_CLOCK_SKEW_SECONDS = 300.0
"""Maximum tolerated issuer/runtime wall-clock skew."""

MAX_LICENCE_FILE_BYTES = 256 * 1024
"""Maximum accepted licence or trust-store document size."""

_SIGNING_DOMAIN = b"SYNAPSE-FLEET-LICENCE\x00v1\x00"
_LICENCE_FIELDS = frozenset(
    {
        "version",
        "product",
        "licence_id",
        "licensee_id",
        "tier",
        "issued_at",
        "not_before",
        "expires_at",
        "hub_limit",
        "signature",
    }
)
_SIGNATURE_FIELDS = frozenset({"version", "algorithm", "key_id", "value"})
_TRUST_FIELDS = frozenset({"version", "keys"})
_TRUST_KEY_FIELDS = frozenset({"key_id", "algorithm", "public_key", "revoked"})
_TIERS = frozenset({"team", "enterprise"})


class LicenceError(RuntimeError):
    """A Fleet licence or its local signing trust is invalid or inaccessible."""


class _DuplicateField(ValueError):
    """Internal signal carrying one duplicate JSON field name."""


@dataclass(frozen=True)
class VerifiedLicence:
    """Verified commercial scope admitted for one Fleet process.

    Parameters
    ----------
    licence_id : str
        Opaque licence identifier assigned by the issuer.
    licensee_id : str
        Opaque named-licensee identifier.
    tier : str
        Accepted commercial tier.
    issued_at : int
        Issuance time as UNIX epoch seconds.
    not_before : int
        First valid UNIX epoch second.
    expires_at : int | None
        Final valid UNIX epoch second, or ``None`` for a perpetual grant.
    hub_limit : int
        Maximum hubs admitted by the signed scope.
    key_id : str
        Fingerprint of the trusted signing key that verified the document.
    """

    licence_id: str
    licensee_id: str
    tier: str
    issued_at: int
    not_before: int
    expires_at: int | None
    hub_limit: int
    key_id: str


@dataclass(frozen=True)
class _TrustedKey:
    """Decoded signing key and its revocation state."""

    public_key: bytes
    revoked: bool


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build one JSON object while rejecting duplicate fields."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateField(key)
        result[key] = value
    return result


def _read_document(path: Path, label: str, *, owner_only: bool) -> bytes:
    """Read one bounded regular file without following its final symlink."""
    if os.name == "nt":
        try:
            return read_owner_only_file_nofollow(
                path, label=label, max_bytes=MAX_LICENCE_FILE_BYTES
            )
        except UnsafeInputFileError as exc:
            raise LicenceError(str(exc)) from None
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise LicenceError(f"{label} is unavailable: {reason}") from None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise LicenceError(f"{label} must be a regular file")
        if metadata.st_uid not in {0, os.geteuid()}:
            raise LicenceError(f"{label} must be owned by root or the running service user")
        permissions = stat.S_IMODE(metadata.st_mode)
        if owner_only and permissions not in {0o400, 0o600}:
            raise LicenceError(f"{label} must use mode 0400 or 0600, not {permissions:04o}")
        if not owner_only and (permissions & 0o400 == 0 or permissions & 0o022):
            raise LicenceError(f"{label} must be owner-readable and not group/world-writable")
        if metadata.st_size > MAX_LICENCE_FILE_BYTES:
            raise LicenceError(f"{label} exceeds {MAX_LICENCE_FILE_BYTES} bytes")
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_LICENCE_FILE_BYTES:
            chunk = os.read(descriptor, MAX_LICENCE_FILE_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise LicenceError(f"{label} could not be read: {reason}") from None
    finally:
        os.close(descriptor)
    raw = b"".join(chunks)
    if len(raw) > MAX_LICENCE_FILE_BYTES:
        raise LicenceError(f"{label} exceeds {MAX_LICENCE_FILE_BYTES} bytes")
    return raw


def _decode_object(raw: bytes, label: str) -> dict[str, object]:
    """Decode one strict UTF-8 JSON object with duplicate detection."""
    try:
        document: object = json.loads(raw, object_pairs_hook=_unique_object)
    except _DuplicateField as exc:
        raise LicenceError(f"{label} repeats field {exc.args[0]!r}") from None
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise LicenceError(f"{label} is not valid UTF-8 JSON") from None
    except (ValueError, RecursionError):
        # An integer past the interpreter's digit limit raises ValueError, and
        # nesting deeper than the decoder can recurse raises RecursionError.
        raise LicenceError(f"{label} exceeds the JSON number or nesting limits") from None
    if not isinstance(document, dict):
        raise LicenceError(f"{label} must be a JSON object")
    return cast("dict[str, object]", document)


def _require_exact_fields(document: dict[str, object], fields: frozenset[str], label: str) -> None:
    """Reject missing or unknown fields in one signed structure."""
    unknown = set(document) - fields
    if unknown:
        raise LicenceError(f"{label} has unknown fields: {', '.join(sorted(unknown))}")
    missing = fields - set(document)
    if missing:
        raise LicenceError(f"{label} is missing fields: {', '.join(sorted(missing))}")


def _nonempty_text(value: object, label: str, *, maximum: int = 256) -> str:
    """Return one bounded non-empty string without rendering bad input."""
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise LicenceError(f"{label} must be a non-empty string of at most {maximum} characters")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise LicenceError(f"{label} must not contain control characters")
    return value.strip()


def _exact_int(value: object, label: str, *, positive: bool = False) -> int:
    """Return an exact non-negative or positive JSON integer."""
    minimum = 1 if positive else 0
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        qualifier = "positive" if positive else "non-negative"
        raise LicenceError(f"{label} must be a {qualifier} integer")
    return value


def _decode_base64(value: object, label: str, expected_bytes: int) -> bytes:
    """Decode one exact-length standard-base64 value."""
    text = _nonempty_text(value, label, maximum=4096)
    try:
        decoded = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise LicenceError(f"{label} must be valid base64") from None
    if len(decoded) != expected_bytes:
        raise LicenceError(f"{label} must decode to {expected_bytes} bytes")
    return decoded


def _parse_trust_store(raw: bytes) -> dict[str, _TrustedKey]:
    """Return trusted Ed25519 keys indexed by their content fingerprint."""
    document = _decode_object(raw, "licence trust store")
    _require_exact_fields(document, _TRUST_FIELDS, "licence trust store")
    version = document["version"]
    if (
        isinstance(version, bool)
        or not isinstance(version, int)
        or version != LICENCE_TRUST_VERSION
    ):
        raise LicenceError("unsupported licence trust-store version")
    raw_keys = document["keys"]
    if not isinstance(raw_keys, list) or not raw_keys:
        raise LicenceError("licence trust store keys must be a non-empty list")
    keys: dict[str, _TrustedKey] = {}
    for index, raw_key in enumerate(raw_keys):
        if not isinstance(raw_key, dict):
            raise LicenceError(f"licence trust key {index} must be an object")
        key = cast("dict[str, object]", raw_key)
        label = f"licence trust key {index}"
        _require_exact_fields(key, _TRUST_KEY_FIELDS, label)
        if key["algorithm"] != LICENCE_SIGNATURE_ALGORITHM:
            raise LicenceError(f"{label} names an unsupported algorithm")
        revoked = key["revoked"]
        if not isinstance(revoked, bool):
            raise LicenceError(f"{label} revoked must be a boolean")
        public_key = _decode_base64(key["public_key"], f"{label} public_key", 32)
        expected_id = f"sha256:{hashlib.sha256(public_key).hexdigest()}"
        key_id = _nonempty_text(key["key_id"], f"{label} key_id")
        if key_id != expected_id:
            raise LicenceError(f"{label} key_id does not match its public key")
        if key_id in keys:
            raise LicenceError("licence trust store contains a duplicate key_id")
        keys[key_id] = _TrustedKey(public_key=public_key, revoked=revoked)
    return keys


def _signature_object(document: dict[str, object]) -> dict[str, object]:
    """Return and validate the licence signature envelope."""
    raw_signature = document["signature"]
    if not isinstance(raw_signature, dict):
        raise LicenceError("licence signature must be an object")
    signature = cast("dict[str, object]", raw_signature)
    _require_exact_fields(signature, _SIGNATURE_FIELDS, "licence signature")
    version = signature["version"]
    if (
        isinstance(version, bool)
        or not isinstance(version, int)
        or version != LICENCE_SIGNATURE_VERSION
    ):
        raise LicenceError("unsupported licence signature version")
    if signature["algorithm"] != LICENCE_SIGNATURE_ALGORITHM:
        raise LicenceError("licence signature names an unsupported algorithm")
    return signature


def _signing_bytes(document: dict[str, object], signature: dict[str, object]) -> bytes:
    """Return domain-separated canonical bytes with only the value omitted."""
    signed_document = dict(document)
    signed_document["signature"] = {
        "version": signature["version"],
        "algorithm": signature["algorithm"],
        "key_id": signature["key_id"],
    }
    try:
        canonical = json.dumps(
            signed_document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, OverflowError):
        raise LicenceError("licence contains data that cannot be signed canonically") from None
    return _SIGNING_DOMAIN + canonical


def _validate_scope(
    document: dict[str, object], *, required_hubs: int, now: float
) -> tuple[str, str, str, int, int, int | None, int]:
    """Validate product, commercial scope, and wall-clock bounds."""
    version = document["version"]
    if (
        isinstance(version, bool)
        or not isinstance(version, int)
        or version != LICENCE_SCHEMA_VERSION
    ):
        raise LicenceError("unsupported licence schema version")
    if document["product"] != LICENCE_PRODUCT:
        raise LicenceError("licence is for a different product")
    licence_id = _nonempty_text(document["licence_id"], "licence_id")
    licensee_id = _nonempty_text(document["licensee_id"], "licensee_id")
    tier = _nonempty_text(document["tier"], "tier")
    if tier not in _TIERS:
        raise LicenceError("licence tier is unsupported")
    issued_at = _exact_int(document["issued_at"], "issued_at")
    not_before = _exact_int(document["not_before"], "not_before")
    if not_before < issued_at:
        raise LicenceError("not_before must not precede issued_at")
    raw_expiry = document["expires_at"]
    expires_at = None if raw_expiry is None else _exact_int(raw_expiry, "expires_at")
    if expires_at is not None and expires_at <= not_before:
        raise LicenceError("expires_at must be later than not_before")
    hub_limit = _exact_int(document["hub_limit"], "hub_limit", positive=True)
    if required_hubs > hub_limit:
        raise LicenceError("licence hub limit is below the configured fleet size")
    if issued_at > now + LICENCE_CLOCK_SKEW_SECONDS:
        raise LicenceError("licence issued_at is in the future")
    if not_before > now + LICENCE_CLOCK_SKEW_SECONDS:
        raise LicenceError("licence is not yet valid")
    if expires_at is not None and expires_at < now - LICENCE_CLOCK_SKEW_SECONDS:
        raise LicenceError("licence has expired")
    return licence_id, licensee_id, tier, issued_at, not_before, expires_at, hub_limit


def verify_licence(
    licence_path: str | Path,
    trust_store_path: str | Path,
    *,
    required_hubs: int,
    clock: Callable[[], float] = time.time,
) -> VerifiedLicence:
    """Verify one offline licence against local Ed25519 signing trust.

    Parameters
    ----------
    licence_path : str | Path
        Owner-only signed licence JSON file.
    trust_store_path : str | Path
        Operator-controlled public signing-key trust store.
    required_hubs : int
        Local hub plus every configured peer that this process will operate.
    clock : Callable[[], float], default=time.time
        UNIX wall-clock source, injectable for deterministic verification.

    Returns
    -------
    VerifiedLicence
        Detached verified commercial scope.

    Raises
    ------
    LicenceError
        If file safety, JSON shape, signature trust, time, product, tier, or
        hub-count enforcement fails. Verification is entirely local.
    """
    if isinstance(required_hubs, bool) or not isinstance(required_hubs, int) or required_hubs <= 0:
        raise LicenceError("required_hubs must be a positive integer")
    now = clock()
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        raise LicenceError("licence verification clock must be finite")
    trust = _parse_trust_store(
        _read_document(
            Path(trust_store_path).expanduser(),
            "licence trust store",
            owner_only=False,
        )
    )
    document = _decode_object(
        _read_document(Path(licence_path).expanduser(), "licence file", owner_only=True),
        "licence file",
    )
    _require_exact_fields(document, _LICENCE_FIELDS, "licence file")
    signature = _signature_object(document)
    key_id = _nonempty_text(signature["key_id"], "licence signature key_id")
    trusted_key = trust.get(key_id)
    if trusted_key is None:
        raise LicenceError("licence signature key is not trusted")
    if trusted_key.revoked:
        raise LicenceError("licence signature key is revoked")
    signature_value = _decode_base64(signature["value"], "licence signature value", 64)
    try:
        Ed25519PublicKey.from_public_bytes(trusted_key.public_key).verify(
            signature_value,
            _signing_bytes(document, signature),
        )
    except (InvalidSignature, ValueError):
        raise LicenceError("licence signature does not verify") from None
    (
        licence_id,
        licensee_id,
        tier,
        issued_at,
        not_before,
        expires_at,
        hub_limit,
    ) = _validate_scope(document, required_hubs=required_hubs, now=float(now))
    return VerifiedLicence(
        licence_id=licence_id,
        licensee_id=licensee_id,
        tier=tier,
        issued_at=issued_at,
        not_before=not_before,
        expires_at=expires_at,
        hub_limit=hub_limit,
        key_id=key_id,
    )
