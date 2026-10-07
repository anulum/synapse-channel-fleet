# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict segment-manifest envelope codec tests
"""Canonical bytes, envelope checksums, and ambiguous-input refusal."""

import json

import pytest

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_manifest_codec import (
    canonical_json_bytes,
    decode_manifest_envelope,
    encode_manifest_envelope,
    sha256_hex,
)


def test_manifest_envelope_round_trip_is_canonical_and_checksummed() -> None:
    """Verify literal canonical bytes, integrity and a public envelope round trip."""
    body: dict[str, object] = {"z": [2, 1], "a": "value"}

    encoded = encode_manifest_envelope(body)

    assert encoded.endswith(b"\n")
    assert decode_manifest_envelope(encoded) == body
    assert canonical_json_bytes(body) == b'{"a":"value","z":[2,1]}'
    assert sha256_hex(b"evidence") == (
        "ee8250fb76e094b34b471f13a73dbbe51d1ae142e9df59d7c0d31ec20f0a0a8e"
    )


def test_manifest_envelope_rejects_checksum_and_shape_tampering() -> None:
    """Refuse changed content and malformed envelope fields before returning a body."""
    document = json.loads(encode_manifest_envelope({"version": 1}))
    document["manifest"]["version"] = 2
    with pytest.raises(JournalIntegrityError, match="checksum"):
        decode_manifest_envelope(json.dumps(document).encode())

    with pytest.raises(JournalIntegrityError, match="envelope fields"):
        decode_manifest_envelope(b'{"manifest":{},"sha256":"0","extra":1}')
    with pytest.raises(JournalIntegrityError, match="body must be an object"):
        decode_manifest_envelope(b'{"manifest":[],"sha256":"0"}')


@pytest.mark.parametrize(
    ("raw", "match"),
    [
        (b"{PRIVATE_MANIFEST_MARKER", "invalid JSON"),
        (b"\xffPRIVATE_MANIFEST_MARKER", "invalid JSON"),
        (
            b"[" * 16_384 + b"0" + b"]" * 16_384,
            "invalid JSON",
        ),
        (b'{"manifest":{},"manifest":{},"sha256":"0"}', "repeats field"),
        (b'{"manifest":NaN,"sha256":"0"}', "invalid JSON"),
    ],
    ids=["invalid-json", "invalid-utf8", "nested-json", "duplicate", "nonfinite"],
)
def test_manifest_envelope_rejects_malformed_duplicate_and_nonfinite_json(
    raw: bytes, match: str
) -> None:
    """Actual parser errors expose authored refusals without echoing their input."""
    with pytest.raises(JournalIntegrityError, match=match) as refusal:
        decode_manifest_envelope(raw)
    if match == "invalid JSON":
        assert str(refusal.value) == "segment manifest is invalid JSON"


@pytest.mark.parametrize("kind", ["unsupported", "nonfinite", "cyclic", "nested"])
def test_canonical_encoder_rejects_non_json_values(kind: str) -> None:
    """Refuse actual caller values through the public encoder with a fixed message."""
    body: dict[str, object] = (
        {"unsupported": {1, 2}} if kind == "unsupported" else {"value": float("nan")}
    )
    if kind == "cyclic":
        body["value"] = body
    elif kind == "nested":
        value: object = 0
        for _ in range(16_384):
            value = [value]
        body["value"] = value
    with pytest.raises(JournalIntegrityError) as refusal:
        encode_manifest_envelope(body)
    assert str(refusal.value) == "segment manifest is not strict JSON"
