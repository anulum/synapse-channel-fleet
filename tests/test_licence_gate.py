# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — offline licence verification tests
"""Exercise signed scope, trust rotation, file safety, and refusal paths."""

from __future__ import annotations

import base64
import dataclasses
import errno
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from licence_test_support import (
    LicenceMaterial,
    licence_document,
    sign_document,
    trust_document,
    write_json,
    write_licence_material,
)
from runtime_type_support import raises_for_invalid_argument
from synapse_fleet import licence_gate
from synapse_fleet.licence_gate import LicenceError, verify_licence

NOW = 2_000_000_000


def _rewrite_licence(material: LicenceMaterial, document: dict[str, object]) -> None:
    write_json(material.licence_path, document, 0o600)


def _rewrite_trust(material: LicenceMaterial, document: dict[str, object]) -> None:
    write_json(material.trust_path, document, 0o644)


def test_valid_signed_scope_is_detached_and_perpetual_expiry_is_supported(tmp_path: Path) -> None:
    material = write_licence_material(tmp_path, now=NOW, hub_limit=3, expires_at=None)

    verified = verify_licence(
        material.licence_path,
        material.trust_path,
        required_hubs=3,
        clock=lambda: NOW,
    )

    assert verified.licence_id == "lic-test-001"
    assert verified.licensee_id == "licensee-test"
    assert verified.tier == "team"
    assert verified.issued_at == verified.not_before == NOW
    assert verified.expires_at is None
    assert verified.hub_limit == 3
    assert verified.key_id == material.key_id


def test_payload_tampering_and_a_different_signing_key_fail_closed(tmp_path: Path) -> None:
    material = write_licence_material(tmp_path, now=NOW)
    tampered = dict(material.document)
    tampered["hub_limit"] = 100
    _rewrite_licence(material, tampered)
    with pytest.raises(LicenceError, match="signature does not verify"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=2,
            clock=lambda: NOW,
        )

    other = Ed25519PrivateKey.generate()
    _rewrite_licence(material, licence_document(other, now=NOW))
    with pytest.raises(LicenceError, match="signature key is not trusted"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=2,
            clock=lambda: NOW,
        )


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda document: document.update(product="other"), "different product"),
        (lambda document: document.update(tier="indie"), "tier is unsupported"),
        (lambda document: document.update(version=2), "schema version"),
        (
            lambda document: document.update(issued_at=NOW + 301, not_before=NOW + 301),
            "issued_at is in the future",
        ),
        (lambda document: document.update(not_before=NOW + 301), "not yet valid"),
        (
            lambda document: document.update(
                issued_at=NOW - 1000,
                not_before=NOW - 1000,
                expires_at=NOW - 301,
            ),
            "has expired",
        ),
        (
            lambda document: document.update(issued_at=NOW, not_before=NOW - 1),
            "not_before must not precede",
        ),
        (
            lambda document: document.update(not_before=NOW, expires_at=NOW),
            "expires_at must be later",
        ),
        (lambda document: document.update(hub_limit=0), "hub_limit must be a positive integer"),
        (lambda document: document.update(hub_limit=True), "hub_limit must be a positive integer"),
    ],
)
def test_resigned_invalid_scope_is_refused_for_its_exact_reason(
    tmp_path: Path, mutate: Callable[[dict[str, Any]], object], match: str
) -> None:
    material = write_licence_material(tmp_path, now=NOW)
    document = dict(material.document)
    mutate(document)
    _rewrite_licence(material, sign_document(document, material.private_key))

    with pytest.raises(LicenceError, match=match):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )


def test_configured_fleet_cannot_exceed_the_signed_hub_limit(tmp_path: Path) -> None:
    material = write_licence_material(tmp_path, now=NOW, hub_limit=2)
    with pytest.raises(LicenceError, match="hub limit is below"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=3,
            clock=lambda: NOW,
        )


@pytest.mark.parametrize("required_hubs", [0, -1, True, 1.5])
def test_required_hub_count_must_be_an_exact_positive_integer(
    tmp_path: Path, required_hubs: object
) -> None:
    material = write_licence_material(tmp_path, now=NOW)
    with raises_for_invalid_argument(
        LicenceError, match="required_hubs", untyped=not isinstance(required_hubs, int)
    ):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=cast(int, required_hubs),
            clock=lambda: NOW,
        )


@pytest.mark.parametrize("clock_value", [float("nan"), float("inf"), 10**400, True, "now"])
def test_verification_clock_must_be_finite(tmp_path: Path, clock_value: float) -> None:
    material = write_licence_material(tmp_path, now=NOW)
    with pytest.raises(LicenceError, match="clock must be finite"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: clock_value,
        )


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda trust: trust.update(version=2), "trust-store version"),
        (lambda trust: trust.update(version=True), "trust-store version"),
        (lambda trust: trust.update(keys=[]), "non-empty list"),
        (lambda trust: trust.update(keys=["bad"]), "key 0 must be an object"),
        (lambda trust: trust["keys"][0].update(extra=1), "unknown fields: extra"),
        (lambda trust: trust["keys"][0].pop("key_id"), "missing fields: key_id"),
        (lambda trust: trust["keys"][0].update(algorithm="rsa"), "unsupported algorithm"),
        (lambda trust: trust["keys"][0].update(revoked="false"), "must be a boolean"),
        (lambda trust: trust["keys"][0].update(key_id="sha256:" + "0" * 64), "does not match"),
        (lambda trust: trust["keys"][0].update(public_key="!"), "valid base64"),
        (
            lambda trust: trust["keys"][0].update(
                public_key=base64.b64encode(b"short").decode("ascii")
            ),
            "decode to 32 bytes",
        ),
    ],
)
def test_trust_store_schema_and_key_material_are_strict(
    tmp_path: Path, mutate: Callable[[dict[str, Any]], object], match: str
) -> None:
    material = write_licence_material(tmp_path, now=NOW)
    trust = trust_document(material.private_key)
    mutate(trust)
    _rewrite_trust(material, trust)

    with pytest.raises(LicenceError, match=match):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )


def test_revoked_and_duplicate_trust_keys_are_refused(tmp_path: Path) -> None:
    material = write_licence_material(tmp_path, now=NOW, revoked=True)
    with pytest.raises(LicenceError, match="signature key is revoked"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )

    trust = trust_document(material.private_key)
    keys = trust["keys"]
    assert isinstance(keys, list) and isinstance(keys[0], dict)
    keys.append(dict(keys[0]))
    _rewrite_trust(material, trust)
    with pytest.raises(LicenceError, match="duplicate key_id"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda document: document.update(extra=1), "unknown fields: extra"),
        (lambda document: document.pop("licence_id"), "missing fields: licence_id"),
        (lambda document: document.update(licence_id=""), "licence_id must be"),
        (lambda document: document.update(licensee_id="x\n"), "control characters"),
        (lambda document: document.update(issued_at=True), "issued_at must be"),
        (lambda document: document.update(not_before=-1), "not_before must be"),
        (lambda document: document.update(expires_at=True), "expires_at must be"),
        (lambda document: document.update(signature=[]), "signature must be an object"),
    ],
)
def test_licence_schema_is_exact_without_coercion(
    tmp_path: Path, mutate: Callable[[dict[str, Any]], object], match: str
) -> None:
    material = write_licence_material(tmp_path, now=NOW)
    document = dict(material.document)
    mutate(document)
    if "signature" in document and isinstance(document["signature"], dict):
        document = sign_document(document, material.private_key)
    _rewrite_licence(material, document)

    with pytest.raises(LicenceError, match=match):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda signature: signature.update(extra=1), "unknown fields: extra"),
        (lambda signature: signature.pop("key_id"), "missing fields: key_id"),
        (lambda signature: signature.update(version=2), "signature version"),
        (lambda signature: signature.update(version=True), "signature version"),
        (lambda signature: signature.update(algorithm="rsa"), "unsupported algorithm"),
        (lambda signature: signature.update(key_id=""), "key_id must be"),
        (lambda signature: signature.update(value="!"), "valid base64"),
        (
            lambda signature: signature.update(value=base64.b64encode(b"short").decode("ascii")),
            "decode to 64 bytes",
        ),
        (
            lambda signature: signature.update(value=base64.b64encode(b"x" * 64).decode("ascii")),
            "does not verify",
        ),
    ],
)
def test_signature_envelope_is_strict_and_verified(
    tmp_path: Path, mutate: Callable[[dict[str, Any]], object], match: str
) -> None:
    material = write_licence_material(tmp_path, now=NOW)
    document = dict(material.document)
    original_signature = document["signature"]
    assert isinstance(original_signature, dict)
    signature = dict(original_signature)
    mutate(signature)
    document["signature"] = signature
    _rewrite_licence(material, document)

    with pytest.raises(LicenceError, match=match):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )


@pytest.mark.parametrize("target", ["licence", "trust"])
def test_duplicate_json_fields_and_non_object_roots_are_rejected(
    tmp_path: Path, target: str
) -> None:
    material = write_licence_material(tmp_path, now=NOW)
    path = material.licence_path if target == "licence" else material.trust_path
    path.write_text('{"version":1,"version":1}', encoding="utf-8")
    path.chmod(0o600 if target == "licence" else 0o644)
    with pytest.raises(LicenceError, match="repeats field"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )

    path.write_text("[]", encoding="utf-8")
    with pytest.raises(LicenceError, match="must be a JSON object"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )


@pytest.mark.parametrize("target", ["licence", "trust"])
@pytest.mark.parametrize(
    "document",
    [b'{"version": ' + b"9" * 5000 + b"}", b"[" * 130_000 + b"]" * 130_000],
    ids=["integer-past-the-digit-limit", "nesting-past-the-recursion-limit"],
)
def test_json_past_the_decoder_limits_is_a_licence_error(
    tmp_path: Path, target: str, document: bytes
) -> None:
    """Both fit the 256 KiB file limit; neither may escape as ValueError or RecursionError."""
    material = write_licence_material(tmp_path, now=NOW)
    path = material.licence_path if target == "licence" else material.trust_path
    path.write_bytes(document)
    with pytest.raises(LicenceError, match="exceeds the JSON number or nesting limits"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )


def test_file_modes_symlinks_size_and_availability_are_enforced(tmp_path: Path) -> None:
    material = write_licence_material(tmp_path, now=NOW)
    trust_directory = tmp_path / "trust-directory"
    trust_directory.mkdir()
    with pytest.raises(LicenceError, match="must be a regular file"):
        verify_licence(
            material.licence_path,
            trust_directory,
            required_hubs=1,
            clock=lambda: NOW,
        )

    material.licence_path.chmod(0o644)
    with pytest.raises(LicenceError, match="mode 0400 or 0600"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )

    material.licence_path.chmod(0o600)
    material.trust_path.chmod(0o666)
    with pytest.raises(LicenceError, match="not group/world-writable"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )

    material.trust_path.chmod(0o644)
    material.licence_path.unlink()
    material.licence_path.symlink_to(material.trust_path)
    with pytest.raises(LicenceError, match="licence file is unavailable"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )

    material.licence_path.unlink()
    material.licence_path.write_bytes(b"x" * (256 * 1024 + 1))
    material.licence_path.chmod(0o600)
    with pytest.raises(LicenceError, match="exceeds"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )

    material.licence_path.unlink()
    with pytest.raises(LicenceError, match="licence file is unavailable"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )


def test_invalid_utf8_and_unreadable_trust_mode_are_rejected(tmp_path: Path) -> None:
    material = write_licence_material(tmp_path, now=NOW)
    material.licence_path.write_bytes(b"\xff")
    with pytest.raises(LicenceError, match="not valid UTF-8 JSON"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )

    _rewrite_licence(material, material.document)
    material.trust_path.chmod(0o200)
    with pytest.raises(LicenceError, match="trust store is unavailable"):
        verify_licence(
            material.licence_path,
            material.trust_path,
            required_hubs=1,
            clock=lambda: NOW,
        )


def test_low_level_licence_reader_bounds_owner_read_and_growth_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "licence.json"
    path.write_bytes(b"{}")
    path.chmod(0o600)

    with monkeypatch.context() as patch:
        patch.setattr(os, "geteuid", lambda: path.stat().st_uid + 1)
        with pytest.raises(LicenceError, match="owned by root or the running service user"):
            licence_gate._read_document(path, "licence file", owner_only=True)

    with monkeypatch.context() as patch:
        patch.setattr(
            os,
            "read",
            lambda _descriptor, _size: (_ for _ in ()).throw(OSError("denied")),
        )
        # Without an operating-system reason the exception's type names the failure.
        with pytest.raises(LicenceError, match="could not be read: OSError$"):
            licence_gate._read_document(path, "licence file", owner_only=True)

    with monkeypatch.context() as patch:
        failure = OSError(errno.EIO, "Input/output error")
        patch.setattr(os, "read", lambda _descriptor, _size: (_ for _ in ()).throw(failure))
        with pytest.raises(LicenceError, match="could not be read: Input/output error$"):
            licence_gate._read_document(path, "licence file", owner_only=True)

    chunks = [b"x" * (licence_gate.MAX_LICENCE_FILE_BYTES + 1)]
    with monkeypatch.context() as patch:
        patch.setattr(os, "read", lambda _descriptor, _size: chunks.pop())
        with pytest.raises(LicenceError, match="exceeds"):
            licence_gate._read_document(path, "licence file", owner_only=True)


@pytest.mark.parametrize("value", [{"set-value"}, float("nan"), float("inf")], ids=str)
def test_signing_payload_refuses_noncanonical_data(value: object) -> None:
    signature = {"version": 1, "algorithm": "ed25519", "key_id": "key"}
    with pytest.raises(LicenceError, match="cannot be signed canonically"):
        licence_gate._signing_bytes({"signature": signature, "unsupported": value}, signature)


def test_an_unavailable_file_names_the_operating_system_reason(tmp_path: Path) -> None:
    material = write_licence_material(tmp_path, now=NOW)
    material.licence_path.unlink()
    with pytest.raises(
        LicenceError, match="licence file is unavailable: No such file or directory$"
    ):
        verify_licence(
            material.licence_path, material.trust_path, required_hubs=1, clock=lambda: NOW
        )


def test_a_licensee_named_in_any_script_verifies_against_the_issuer_signature(
    tmp_path: Path,
) -> None:
    """The issuer signs canonical UTF-8, not ASCII escapes, so non-ASCII text must verify."""
    material = write_licence_material(tmp_path, now=NOW)
    name = "Zürich Ωmega — 研究所"
    _rewrite_licence(material, licence_document(material.private_key, now=NOW, licensee_id=name))
    verified = verify_licence(
        material.licence_path, material.trust_path, required_hubs=1, clock=lambda: NOW
    )
    assert verified.licensee_id == name


def test_a_licence_issued_at_the_epoch_without_expiry_verifies(tmp_path: Path) -> None:
    """Times are non-negative integers, so zero is a valid issue time; hub_limit is positive."""
    material = write_licence_material(tmp_path, now=0, expires_at=None)
    verified = verify_licence(
        material.licence_path, material.trust_path, required_hubs=1, clock=lambda: NOW
    )
    assert (verified.issued_at, verified.not_before, verified.expires_at) == (0, 0, None)


def test_a_verified_licence_cannot_change_after_verification(tmp_path: Path) -> None:
    material = write_licence_material(tmp_path, now=NOW)
    verified = verify_licence(
        material.licence_path, material.trust_path, required_hubs=1, clock=lambda: NOW
    )
    field = "hub_limit"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(verified, field, 10_000)
