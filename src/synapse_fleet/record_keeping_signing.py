# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — Ed25519 receipt binding for record-keeping exports
"""Sign and verify framework-tagged record-keeping exports using Core Ed25519 keys."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import NoReturn, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from synapse_channel.federation_api.receipts import (
    check_receipt_merkle_signature,
    load_receipt_signing_key,
    load_receipt_verification_key,
    sign_merkle_commitment,
)

from synapse_fleet.safe_input_files import UnsafeInputFileError, read_regular_file_nofollow

DEFAULT_FRAMEWORK = "eu-ai-act"
"""Default record-keeping framework profile."""

SUPPORTED_FRAMEWORKS: tuple[str, ...] = (DEFAULT_FRAMEWORK,)
"""Closed set of supported record-keeping framework profiles."""

BUNDLE_SIGNATURE_DOMAIN = b"synapse-fleet.record-keeping-bundle.v1\n"
"""Domain separation prefix signed by the Ed25519 receipt key over ``bundle_sha256``."""

BUNDLE_SIGNATURE_ALGORITHM = "ed25519"
"""Required signature algorithm identifier for signed record-keeping bundles."""

MAX_EXPORT_DOCUMENT_BYTES = 16 * 1024 * 1024
"""Maximum bytes admitted when reading a signed record-keeping export file."""


class _DuplicateJsonField(ValueError):
    """Internal strict-JSON signal carrying one repeated key."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build one JSON object while refusing duplicate field names."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonField(key)
        result[key] = value
    return result


def _reject_constant(value: str) -> NoReturn:
    """Refuse non-standard JSON constants such as NaN or Infinity."""
    raise ValueError(f"non-finite JSON constant {value!r}")


def validate_framework(framework: object) -> str:
    """Validate and return a supported record-keeping framework identifier.

    Parameters
    ----------
    framework : object
        Caller-supplied framework name.

    Returns
    -------
    str
        Validated framework identifier.

    Raises
    ------
    ValueError
        If ``framework`` is not a member of ``SUPPORTED_FRAMEWORKS``.
    """
    if not isinstance(framework, str) or framework not in SUPPORTED_FRAMEWORKS:
        raise ValueError(
            f"unsupported record-keeping framework {framework!r}; "
            f"supported: {', '.join(SUPPORTED_FRAMEWORKS)}"
        )
    return framework


def _canonical_bundle_sha256(unsigned_body: Mapping[str, object]) -> str:
    """Compute the canonical SHA-256 digest of an unsigned export mapping."""
    encoded = json.dumps(
        unsigned_body,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def sign_record_keeping_export(
    document: Mapping[str, object],
    *,
    signing_key_path: str | Path,
) -> dict[str, object]:
    """Bind one record-keeping export to both Core Merkle and bundle Ed25519 signatures.

    Parameters
    ----------
    document : collections.abc.Mapping[str, object]
        Unsigned record-keeping export mapping containing ``merkle``.
    signing_key_path : str or pathlib.Path
        Existing owner-only Ed25519 private key from ``synapse merkle keygen``.

    Returns
    -------
    dict[str, object]
        Copy of ``document`` carrying a ``verification`` envelope with Core's
        ``merkle_signature`` and an Ed25519 ``bundle_signature`` over the
        canonical SHA-256 of the unsigned bundle body.

    Raises
    ------
    ValueError
        If ``document`` lacks a valid ``merkle`` mapping, already carries a
        ``verification`` envelope, or the signing key cannot be loaded.
    """
    if "verification" in document:
        raise ValueError("record-keeping export already contains a verification envelope")
    raw_merkle = document.get("merkle")
    if not isinstance(raw_merkle, Mapping):
        raise ValueError("record-keeping export requires a merkle commitment object")
    merkle = cast("Mapping[str, object]", raw_merkle)
    unsigned_body = dict(document)
    bundle_sha256 = _canonical_bundle_sha256(unsigned_body)
    key = load_receipt_signing_key(signing_key_path)
    merkle_signature = sign_merkle_commitment(merkle, key=key)
    raw_signature = key.private_key.sign(BUNDLE_SIGNATURE_DOMAIN + bundle_sha256.encode("ascii"))
    return {
        **unsigned_body,
        "verification": {
            "merkle": dict(merkle),
            "merkle_signature": merkle_signature,
            "bundle_sha256": bundle_sha256,
            "bundle_signature": {
                "algorithm": BUNDLE_SIGNATURE_ALGORITHM,
                "key_id": key.key_id,
                "value": base64.b64encode(raw_signature).decode("ascii"),
            },
        },
    }


def verify_record_keeping_export(
    document: Mapping[str, object],
    *,
    verification_key_path: str | Path,
) -> dict[str, object]:
    """Verify both the Core Merkle signature and full-bundle Ed25519 binding.

    Parameters
    ----------
    document : collections.abc.Mapping[str, object]
        Signed record-keeping export JSON object.
    verification_key_path : str or pathlib.Path
        Trusted ``.pub`` verification key written by ``synapse merkle keygen``.

    Returns
    -------
    dict[str, object]
        Verification summary naming ``key_id``, ``framework``, ``schema``,
        ``bundle_sha256``, and ``merkle_root``.

    Raises
    ------
    ValueError
        If the verification key, Merkle signature, bundle digest, or Ed25519
        bundle signature fails validation.
    """
    verify_key = load_receipt_verification_key(verification_key_path)
    raw_verification = document.get("verification")
    if not isinstance(raw_verification, Mapping):
        raise ValueError("record-keeping export is missing its verification envelope")
    verification = cast("Mapping[str, object]", raw_verification)

    raw_merkle = document.get("merkle")
    if not isinstance(raw_merkle, Mapping) or verification.get("merkle") != raw_merkle:
        raise ValueError("verification merkle commitment does not match export merkle")
    merkle_check = check_receipt_merkle_signature(
        document,
        trusted_keys={verify_key.key_id: verify_key.public_key},
    )
    if merkle_check.status != "pass":
        raise ValueError(f"merkle signature verification failed: {merkle_check.reason}")

    unsigned_body = {key: value for key, value in document.items() if key != "verification"}
    expected_sha256 = _canonical_bundle_sha256(unsigned_body)
    recorded_sha256 = verification.get("bundle_sha256")
    if not isinstance(recorded_sha256, str) or recorded_sha256 != expected_sha256:
        raise ValueError("record-keeping bundle SHA-256 does not match its signed content")

    raw_bundle_sig = verification.get("bundle_signature")
    if not isinstance(raw_bundle_sig, Mapping):
        raise ValueError("record-keeping export is missing its bundle_signature object")
    bundle_sig = cast("Mapping[str, object]", raw_bundle_sig)
    if bundle_sig.get("algorithm") != BUNDLE_SIGNATURE_ALGORITHM:
        raise ValueError("unsupported record-keeping bundle signature algorithm")
    if bundle_sig.get("key_id") != verify_key.key_id:
        raise ValueError("record-keeping bundle signature key_id does not match trusted key")
    raw_sig_value = bundle_sig.get("value")
    if not isinstance(raw_sig_value, str) or not raw_sig_value:
        raise ValueError("record-keeping bundle signature value is missing")
    try:
        signature_bytes = base64.b64decode(raw_sig_value, validate=True)
    except ValueError:
        raise ValueError("record-keeping bundle signature is not valid base64") from None

    public_key = Ed25519PublicKey.from_public_bytes(verify_key.public_key)
    try:
        public_key.verify(
            signature_bytes,
            BUNDLE_SIGNATURE_DOMAIN + expected_sha256.encode("ascii"),
        )
    except InvalidSignature:
        raise ValueError("record-keeping bundle Ed25519 signature is invalid") from None

    merkle_root = raw_merkle.get("root")
    return {
        "verified": True,
        "key_id": verify_key.key_id,
        "framework": unsigned_body.get("framework"),
        "schema": unsigned_body.get("schema"),
        "bundle_sha256": expected_sha256,
        "merkle_root": merkle_root if isinstance(merkle_root, str) else "",
    }


def read_record_keeping_export_file(path: str | Path) -> dict[str, object]:
    """Read and strictly decode a signed record-keeping export JSON file.

    Parameters
    ----------
    path : str or pathlib.Path
        Existing non-symlink JSON export file.

    Returns
    -------
    dict[str, object]
        Decoded JSON mapping with duplicate keys and non-finite constants refused.

    Raises
    ------
    ValueError
        If the file is unreadable, oversized, symlinked, or invalid JSON.
    """
    try:
        raw = read_regular_file_nofollow(
            Path(path),
            label="record-keeping export",
            max_bytes=MAX_EXPORT_DOCUMENT_BYTES,
        )
    except UnsafeInputFileError as exc:
        raise ValueError(str(exc)) from None
    try:
        decoded: object = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except _DuplicateJsonField as exc:
        raise ValueError(f"record-keeping export repeats field {exc.args[0]!r}") from None
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
        raise ValueError("record-keeping export is not valid strict JSON") from None
    if not isinstance(decoded, dict):
        raise ValueError("record-keeping export must contain a JSON object")
    return cast("dict[str, object]", decoded)
