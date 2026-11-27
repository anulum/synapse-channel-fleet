# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — deterministic SLSA provenance input and offline DSSE Ed25519 signing
"""Build, sign, and verify deterministic SLSA provenance statements."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final, cast

MAX_ARTIFACT_BYTES: Final = 1_073_741_824
MAX_TEXT_LENGTH: Final = 512
MAX_KEY_BYTES: Final = 65_536
MAX_ENVELOPE_BYTES: Final = 16 * 1024 * 1024
DSSE_PAYLOAD_TYPE: Final = "application/vnd.in-toto+json"
DSSE_SIGNATURE_ALGORITHM: Final = "ed25519"
IN_TOTO_STATEMENT_TYPE: Final = "https://in-toto.io/Statement/v1"
SLSA_PREDICATE_TYPE: Final = "https://slsa.dev/provenance/v1"
SHA256_PATTERN: Final = re.compile(r"^[0-9a-f]{64}$")
SOURCE_SHA_PATTERN: Final = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


class ProvenanceInputError(ValueError):
    """Raised when provenance input is unsafe or internally inconsistent."""


def _bounded_text(value: str, field: str) -> str:
    if not value or len(value) > MAX_TEXT_LENGTH:
        raise ProvenanceInputError(f"{field} must contain 1..{MAX_TEXT_LENGTH} characters")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ProvenanceInputError(f"{field} must not contain control characters")
    return value


def _sha256_file(path: Path) -> tuple[str, int]:
    if path.is_symlink() or not path.is_file():
        raise ProvenanceInputError(f"artifact must be a regular non-symlink file: {path}")
    size = path.stat().st_size
    if size > MAX_ARTIFACT_BYTES:
        raise ProvenanceInputError(f"artifact exceeds {MAX_ARTIFACT_BYTES} bytes: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest(), size


def _subjects(paths: Sequence[Path]) -> list[dict[str, object]]:
    if not paths:
        raise ProvenanceInputError("at least one artifact is required")
    subjects: list[dict[str, object]] = []
    names: set[str] = set()
    for path in paths:
        name = path.name
        if name in names:
            raise ProvenanceInputError(f"artifact basenames must be unique: {name}")
        names.add(name)
        digest, size = _sha256_file(path)
        subjects.append(
            {
                "name": name,
                "digest": {"sha256": digest},
                "annotations": {"size": size},
            }
        )
    return sorted(subjects, key=lambda subject: str(subject["name"]))


def build_statement(
    *,
    repository: str,
    source_ref: str,
    source_sha: str,
    workflow_ref: str,
    runner_os: str,
    python_version: str,
    core_version: str,
    core_wheel_sha256: str,
    artifacts: Sequence[Path],
) -> dict[str, object]:
    """Return one deterministic, unsigned in-toto/SLSA provenance statement."""
    repository = _bounded_text(repository, "repository")
    source_ref = _bounded_text(source_ref, "source ref")
    workflow_ref = _bounded_text(workflow_ref, "workflow ref")
    runner_os = _bounded_text(runner_os, "runner OS")
    python_version = _bounded_text(python_version, "Python version")
    core_version = _bounded_text(core_version, "Core version")
    if SOURCE_SHA_PATTERN.fullmatch(source_sha) is None:
        raise ProvenanceInputError("source SHA must be 40 or 64 lowercase hexadecimal characters")
    if SHA256_PATTERN.fullmatch(core_wheel_sha256) is None:
        raise ProvenanceInputError("Core wheel SHA-256 must be 64 lowercase hexadecimal characters")

    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": _subjects(artifacts),
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": (
                    "https://anulum.li/synapse-channel-fleet/github-actions-private-build/v1"
                ),
                "externalParameters": {
                    "source": {
                        "repository": repository,
                        "ref": source_ref,
                        "sha": source_sha,
                    }
                },
                "internalParameters": {
                    "workflowRef": workflow_ref,
                    "runnerOS": runner_os,
                    "pythonVersion": python_version,
                },
                "resolvedDependencies": [
                    {
                        "uri": f"pkg:pypi/synapse-channel@{core_version}",
                        "digest": {"sha256": core_wheel_sha256},
                    }
                ],
            },
            "runDetails": {
                "builder": {"id": "https://github.com/actions/runner"},
            },
        },
    }


def write_statement(path: Path, statement: Mapping[str, object]) -> None:
    """Create one owner-only JSON document without replacing an existing path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(path, flags, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(dict(statement), handle, allow_nan=False, indent=2, sort_keys=True)
            handle.write("\n")
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Return the DSSE v1 Pre-Authentication Encoding for ``payload_type`` and ``payload``."""
    payload_type_bytes = payload_type.encode("utf-8")
    prefix = (
        f"DSSEv1 {len(payload_type_bytes)} ".encode("ascii")
        + payload_type_bytes
        + f" {len(payload)} ".encode("ascii")
    )
    return prefix + payload


def _reject_json_constant(token: str) -> object:
    raise ProvenanceInputError(f"non-finite JSON constant is not allowed: {token}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ProvenanceInputError(f"duplicate JSON object key is not allowed: {key}")
        result[key] = value
    return result


def _strict_json_loads(raw: bytes, *, label: str) -> object:
    """Decode UTF-8 JSON while rejecting duplicate keys and non-finite constants."""
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ProvenanceInputError(f"{label} is not valid UTF-8 JSON") from None


def _canonical_json_bytes(document: Mapping[str, object]) -> bytes:
    """Encode ``document`` as deterministic ASCII canonical JSON."""
    return json.dumps(
        document,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")


def _read_bounded_regular_file(path: Path, *, label: str, max_bytes: int) -> bytes:
    """Read one regular non-symlink file within ``max_bytes``."""
    if path.is_symlink() or not path.is_file():
        raise ProvenanceInputError(f"{label} must be a regular non-symlink file: {path}")
    size = path.stat().st_size
    if size > max_bytes:
        raise ProvenanceInputError(f"{label} exceeds {max_bytes} bytes: {path}")
    return path.read_bytes()


def _load_ed25519_signing_key(path: Path) -> tuple[str, object]:
    """Load an owner-only Ed25519 PKCS#8 PEM private key and compute its 16-hex key id."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    raw = _read_bounded_regular_file(path, label="signing key", max_bytes=MAX_KEY_BYTES)
    if path.stat().st_mode & 0o077:
        raise ProvenanceInputError(f"signing key must be owner-only (mode 0600): {path}")
    try:
        private_key = serialization.load_pem_private_key(raw, password=None)
    except (TypeError, ValueError):
        raise ProvenanceInputError(f"signing key is not a valid PEM private key: {path}") from None
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ProvenanceInputError(f"signing key must be an Ed25519 private key: {path}")
    raw_public = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    key_id = hashlib.sha256(raw_public).hexdigest()[:16]
    return key_id, private_key


def _load_ed25519_verification_key(path: Path) -> tuple[str, bytes]:
    """Load and self-verify one Ed25519 JSON ``.pub`` verification key."""
    raw = _read_bounded_regular_file(path, label="verification key", max_bytes=MAX_KEY_BYTES)
    decoded = _strict_json_loads(raw, label=f"verification key ({path})")
    if not isinstance(decoded, Mapping):
        raise ProvenanceInputError(f"verification key must be a JSON object: {path}")
    doc = cast("Mapping[str, object]", decoded)
    if doc.get("algorithm") != DSSE_SIGNATURE_ALGORITHM:
        raise ProvenanceInputError(f"verification key algorithm must be ed25519: {path}")
    raw_hex = doc.get("public_key")
    if not isinstance(raw_hex, str):
        raise ProvenanceInputError(f"verification key public_key must be hex: {path}")
    try:
        public_bytes = bytes.fromhex(raw_hex)
    except ValueError:
        raise ProvenanceInputError(f"verification key public_key must be hex: {path}") from None
    if len(public_bytes) != 32:
        raise ProvenanceInputError(f"verification key must be 32 bytes: {path}")
    expected_id = hashlib.sha256(public_bytes).hexdigest()[:16]
    if doc.get("key_id") != expected_id:
        raise ProvenanceInputError(f"verification key_id does not match public key bytes: {path}")
    return expected_id, public_bytes


def sign_statement_dsse(
    statement: Mapping[str, object],
    *,
    signing_key_path: Path,
) -> dict[str, object]:
    """Wrap and sign one in-toto/SLSA statement in a DSSE v1 Ed25519 envelope."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key_id, loaded = _load_ed25519_signing_key(signing_key_path)
    private_key = cast("Ed25519PrivateKey", loaded)
    payload_bytes = _canonical_json_bytes(statement)
    signature = private_key.sign(dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes))
    return {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [
            {
                "keyid": key_id,
                "sig": base64.b64encode(signature).decode("ascii"),
            }
        ],
    }


def verify_statement_dsse(
    envelope: Mapping[str, object],
    *,
    verification_key_path: Path,
) -> dict[str, object]:
    """Verify a DSSE v1 Ed25519 provenance envelope and return its decoded statement."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    key_id, public_bytes = _load_ed25519_verification_key(verification_key_path)
    if set(envelope) != {"payloadType", "payload", "signatures"}:
        raise ProvenanceInputError("DSSE envelope fields are invalid")
    if envelope["payloadType"] != DSSE_PAYLOAD_TYPE:
        raise ProvenanceInputError("DSSE envelope payloadType must be application/vnd.in-toto+json")
    raw_payload = envelope["payload"]
    if not isinstance(raw_payload, str) or not raw_payload:
        raise ProvenanceInputError("DSSE envelope payload must be non-empty base64")
    try:
        payload_bytes = base64.b64decode(raw_payload, validate=True)
    except ValueError:
        raise ProvenanceInputError("DSSE envelope payload is not valid base64") from None

    raw_signatures = envelope["signatures"]
    if not isinstance(raw_signatures, list) or not raw_signatures:
        raise ProvenanceInputError("DSSE envelope must contain at least one signature")

    seen_keyids: set[str] = set()
    matched_sig: bytes | None = None
    for item in raw_signatures:
        if not isinstance(item, Mapping) or set(item) != {"keyid", "sig"}:
            raise ProvenanceInputError("DSSE signature entry is malformed")
        sig_entry = cast("Mapping[str, object]", item)
        entry_keyid = sig_entry["keyid"]
        raw_sig = sig_entry["sig"]
        if not isinstance(entry_keyid, str) or not entry_keyid:
            raise ProvenanceInputError("DSSE signature keyid must be a non-empty string")
        if entry_keyid in seen_keyids:
            raise ProvenanceInputError(f"DSSE envelope contains duplicate keyid: {entry_keyid}")
        seen_keyids.add(entry_keyid)
        if not isinstance(raw_sig, str) or not raw_sig:
            raise ProvenanceInputError("DSSE signature value must be non-empty base64")
        if entry_keyid == key_id:
            try:
                matched_sig = base64.b64decode(raw_sig, validate=True)
            except ValueError:
                raise ProvenanceInputError("DSSE signature value is not valid base64") from None
    if matched_sig is None:
        raise ProvenanceInputError(f"DSSE envelope carries no signature for trusted key {key_id}")

    public_key = Ed25519PublicKey.from_public_bytes(public_bytes)
    try:
        public_key.verify(matched_sig, dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes))
    except InvalidSignature:
        raise ProvenanceInputError("DSSE Ed25519 signature verification failed") from None

    decoded = _strict_json_loads(payload_bytes, label="DSSE payload")
    if not isinstance(decoded, dict):
        raise ProvenanceInputError("DSSE payload must decode to a JSON object")
    statement = cast("dict[str, object]", decoded)
    if (
        statement.get("_type") != IN_TOTO_STATEMENT_TYPE
        or statement.get("predicateType") != SLSA_PREDICATE_TYPE
    ):
        raise ProvenanceInputError("DSSE payload is not a SLSA v1 in-toto statement")
    return statement


def verify_dsse_file(envelope_path: Path, *, verification_key_path: Path) -> dict[str, object]:
    """Read and verify one DSSE provenance envelope file offline."""
    raw = _read_bounded_regular_file(
        envelope_path,
        label="DSSE envelope",
        max_bytes=MAX_ENVELOPE_BYTES,
    )
    decoded = _strict_json_loads(raw, label=f"DSSE envelope ({envelope_path})")
    if not isinstance(decoded, Mapping):
        raise ProvenanceInputError(f"DSSE envelope must be a JSON object: {envelope_path}")
    return verify_statement_dsse(
        cast("Mapping[str, object]", decoded),
        verification_key_path=verification_key_path,
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", default=None)
    parser.add_argument("--source-ref", default=None)
    parser.add_argument("--source-sha", default=None)
    parser.add_argument("--workflow-ref", default=None)
    parser.add_argument("--runner-os", default=None)
    parser.add_argument("--python-version", default=None)
    parser.add_argument("--core-version", default=None)
    parser.add_argument("--core-wheel-sha256", default=None)
    parser.add_argument("--artifact", action="append", default=None, type=Path)
    parser.add_argument("--output", default=None, type=Path)
    parser.add_argument("--signing-key", default=None, type=Path)
    parser.add_argument("--dsse-output", default=None, type=Path)
    parser.add_argument("--verify-dsse", default=None, type=Path)
    parser.add_argument("--verification-key", default=None, type=Path)
    return parser


def _require_build_arguments(arguments: argparse.Namespace) -> None:
    """Ensure every required build-mode argument is supplied."""
    required = (
        ("repository", "--repository"),
        ("source_ref", "--source-ref"),
        ("source_sha", "--source-sha"),
        ("workflow_ref", "--workflow-ref"),
        ("runner_os", "--runner-os"),
        ("python_version", "--python-version"),
        ("core_version", "--core-version"),
        ("core_wheel_sha256", "--core-wheel-sha256"),
        ("artifact", "--artifact"),
        ("output", "--output"),
    )
    missing = [flag for attr, flag in required if getattr(arguments, attr) is None]
    if missing:
        raise ProvenanceInputError("missing required build arguments: " + ", ".join(missing))


def main(argv: Sequence[str] | None = None) -> int:
    """Build/sign a provenance statement or verify one DSSE provenance envelope."""
    arguments = _parser().parse_args(argv)
    try:
        if arguments.verify_dsse is not None:
            if arguments.verification_key is None:
                raise ProvenanceInputError("--verify-dsse requires --verification-key")
            if (
                arguments.output is not None
                or arguments.signing_key is not None
                or arguments.dsse_output is not None
            ):
                raise ProvenanceInputError(
                    "--verify-dsse cannot be combined with build or signing output flags"
                )
            statement = verify_dsse_file(
                arguments.verify_dsse,
                verification_key_path=arguments.verification_key,
            )
            summary = {"verified": True, "subject": statement.get("subject")}
            print(json.dumps(summary, sort_keys=True))
            return 0
        signing_pair: tuple[Path, Path] | None = None
        if arguments.signing_key is not None or arguments.dsse_output is not None:
            if arguments.signing_key is None or arguments.dsse_output is None:
                raise ProvenanceInputError(
                    "--signing-key and --dsse-output must be supplied together"
                )
            signing_pair = (arguments.signing_key, arguments.dsse_output)
        _require_build_arguments(arguments)
        statement = build_statement(
            repository=arguments.repository,
            source_ref=arguments.source_ref,
            source_sha=arguments.source_sha,
            workflow_ref=arguments.workflow_ref,
            runner_os=arguments.runner_os,
            python_version=arguments.python_version,
            core_version=arguments.core_version,
            core_wheel_sha256=arguments.core_wheel_sha256,
            artifacts=arguments.artifact,
        )
        if signing_pair is None:
            write_statement(arguments.output, statement)
        else:
            signing_key_path, dsse_output_path = signing_pair
            if arguments.output.resolve() == dsse_output_path.resolve():
                raise ProvenanceInputError("--output and --dsse-output must be distinct paths")
            envelope = sign_statement_dsse(statement, signing_key_path=signing_key_path)
            write_statement(arguments.output, statement)
            write_statement(dsse_output_path, envelope)
    except (OSError, ProvenanceInputError) as exc:
        _parser().error(str(exc))
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised by CI as a script
    raise SystemExit(main())
