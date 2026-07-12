# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — signed licence test material
"""Create independently signed licence fixtures for public-surface tests."""

import base64
import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_SIGNING_DOMAIN = b"SYNAPSE-FLEET-LICENCE\x00v1\x00"


class _DefaultExpiry:
    pass


_DEFAULT_EXPIRY = _DefaultExpiry()


@dataclass(frozen=True)
class LicenceMaterial:
    licence_path: Path
    trust_path: Path
    private_key: Ed25519PrivateKey
    document: dict[str, object]
    key_id: str


def public_key_bytes(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def key_id_for(private_key: Ed25519PrivateKey) -> str:
    return f"sha256:{hashlib.sha256(public_key_bytes(private_key)).hexdigest()}"


def signing_bytes(document: dict[str, object]) -> bytes:
    signed = dict(document)
    raw_signature = document.get("signature")
    if not isinstance(raw_signature, dict):
        raise ValueError("test licence signature must be an object")
    signature = dict(cast("dict[str, object]", raw_signature))
    signature.pop("value", None)
    signed["signature"] = signature
    canonical = json.dumps(
        signed,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return _SIGNING_DOMAIN + canonical


def sign_document(document: dict[str, object], private_key: Ed25519PrivateKey) -> dict[str, object]:
    loaded: object = json.loads(json.dumps(document))
    if not isinstance(loaded, dict):
        raise ValueError("test licence document must be an object")
    signed = cast("dict[str, object]", loaded)
    raw_signature = signed.get("signature")
    if not isinstance(raw_signature, dict):
        raise ValueError("test licence signature must be an object")
    signature = dict(cast("dict[str, object]", raw_signature))
    signature["value"] = base64.b64encode(private_key.sign(signing_bytes(signed))).decode("ascii")
    signed["signature"] = signature
    return signed


def licence_document(
    private_key: Ed25519PrivateKey,
    *,
    now: int | None = None,
    licence_id: str = "lic-test-001",
    licensee_id: str = "licensee-test",
    tier: str = "team",
    hub_limit: int = 5,
    expires_at: int | None | _DefaultExpiry = _DEFAULT_EXPIRY,
) -> dict[str, object]:
    issued_at = int(time.time()) if now is None else now
    expiry = issued_at + 3600 if isinstance(expires_at, _DefaultExpiry) else expires_at
    document: dict[str, object] = {
        "version": 1,
        "product": "synapse-channel-fleet",
        "licence_id": licence_id,
        "licensee_id": licensee_id,
        "tier": tier,
        "issued_at": issued_at,
        "not_before": issued_at,
        "expires_at": expiry,
        "hub_limit": hub_limit,
        "signature": {
            "version": 1,
            "algorithm": "ed25519",
            "key_id": key_id_for(private_key),
            "value": "",
        },
    }
    return sign_document(document, private_key)


def trust_document(
    private_key: Ed25519PrivateKey,
    *,
    revoked: bool = False,
) -> dict[str, object]:
    return {
        "version": 1,
        "keys": [
            {
                "key_id": key_id_for(private_key),
                "algorithm": "ed25519",
                "public_key": base64.b64encode(public_key_bytes(private_key)).decode("ascii"),
                "revoked": revoked,
            }
        ],
    }


def write_json(path: Path, document: object, mode: int) -> None:
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(mode)


def write_licence_material(
    directory: Path,
    *,
    private_key: Ed25519PrivateKey | None = None,
    now: int | None = None,
    hub_limit: int = 5,
    expires_at: int | None | _DefaultExpiry = _DEFAULT_EXPIRY,
    revoked: bool = False,
) -> LicenceMaterial:
    key = private_key or Ed25519PrivateKey.generate()
    document = licence_document(
        key,
        now=now,
        hub_limit=hub_limit,
        expires_at=expires_at,
    )
    licence_path = directory / "fleet.licence.json"
    trust_path = directory / "licence-trust.json"
    write_json(licence_path, document, 0o600)
    write_json(trust_path, trust_document(key, revoked=revoked), 0o644)
    return LicenceMaterial(
        licence_path=licence_path,
        trust_path=trust_path,
        private_key=key,
        document=document,
        key_id=key_id_for(key),
    )
