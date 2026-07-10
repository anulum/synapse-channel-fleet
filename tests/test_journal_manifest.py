# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for immutable journal segment manifests
"""Checksum-chain construction, strict decoding, ordering, and compaction."""

import json

import pytest

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_manifest import (
    SegmentManifest,
    SegmentRecord,
    decode_manifest,
)
from synapse_fleet.journal_manifest_codec import encode_manifest_envelope


def _record(ordinal, first_seq, last_seq, previous=None, data=None):
    payload = data or (f'{{"seq":{first_seq}}}\n').encode()
    return SegmentRecord.create(
        ordinal=ordinal,
        first_seq=first_seq,
        last_seq=last_seq,
        event_count=last_seq - first_seq + 1,
        data=payload,
        previous_chain_sha256=previous,
    )


def _manifest():
    first = _record(1, 1, 2)
    second = _record(2, 4, 5, first.chain_sha256)
    return SegmentManifest(peer_id="hub-b").append(first).append(second)


def test_manifest_round_trip_preserves_ordered_checksum_chain():
    manifest = _manifest()

    decoded = decode_manifest(manifest.to_bytes(), "hub-b")

    assert decoded == manifest
    assert decoded.head_chain_sha256 == manifest.segments[-1].chain_sha256
    assert decoded.sealed_last_seq == 5
    assert decoded.next_ordinal == 3
    assert decoded.segments[0].filename.startswith("00000000000000000001-")


def test_prune_compacts_only_the_checkpoint_covered_prefix():
    manifest = _manifest()
    first, second = manifest.segments

    unchanged, removed = manifest.prune_through(None)
    assert unchanged is manifest
    assert removed == ()

    compact, removed = manifest.prune_through(first.chain_sha256)
    assert removed == (first,)
    assert compact.base_last_seq == first.last_seq
    assert compact.base_chain_sha256 == first.chain_sha256
    assert compact.segments == (second,)
    assert compact.next_ordinal == 3

    fully_compact, removed = compact.prune_through(second.chain_sha256)
    assert removed == (second,)
    assert fully_compact.segments == ()
    assert fully_compact.sealed_last_seq == 5
    assert fully_compact.head_chain_sha256 == second.chain_sha256
    already_compact, removed = fully_compact.prune_through(second.chain_sha256)
    assert already_compact is fully_compact
    assert removed == ()

    with pytest.raises(JournalIntegrityError, match="not retained"):
        manifest.prune_through("f" * 64)


@pytest.mark.parametrize(
    ("field", "value", "match"),
    [
        ("ordinal", 0, "ordinal"),
        ("ordinal", True, "ordinal"),
        ("first_seq", 0, "first_seq"),
        ("last_seq", 0, "last_seq"),
        ("event_count", 0, "event_count"),
        ("byte_count", 0, "byte_count"),
        ("sha256", "bad", "sha256"),
        ("previous_chain_sha256", "bad", "previous_chain"),
        ("chain_sha256", "bad", "chain_sha256"),
        ("filename", "../escape", "filename"),
    ],
)
def test_segment_record_rejects_invalid_fields(field, value, match):
    values = _record(1, 1, 1).to_dict()
    values[field] = value
    with pytest.raises(JournalIntegrityError, match=match):
        SegmentRecord(**values)


def test_segment_record_rejects_range_filename_and_chain_mismatch():
    record = _record(1, 1, 1)
    values = record.to_dict()
    values["first_seq"] = 2
    with pytest.raises(JournalIntegrityError, match="must not exceed"):
        SegmentRecord(**values)

    values = record.to_dict()
    values["filename"] = values["filename"].replace(
        "00000000000000000001", "00000000000000000002", 1
    )
    with pytest.raises(JournalIntegrityError, match="does not match"):
        SegmentRecord(**values)

    values = record.to_dict()
    values["chain_sha256"] = "f" * 64
    with pytest.raises(JournalIntegrityError, match="chain digest"):
        SegmentRecord(**values)


def test_manifest_rejects_invalid_base_order_range_and_chain():
    first = _record(1, 1, 1)
    second = _record(2, 2, 2, first.chain_sha256)
    with pytest.raises(JournalIntegrityError, match="peer_id"):
        SegmentManifest(peer_id="")
    with pytest.raises(JournalIntegrityError, match="both empty or set"):
        SegmentManifest(peer_id="hub-b", base_last_seq=1)
    with pytest.raises(JournalIntegrityError, match="both empty or set"):
        SegmentManifest(peer_id="hub-b", base_chain_sha256="a" * 64)
    with pytest.raises(JournalIntegrityError, match="ordinals"):
        SegmentManifest(peer_id="hub-b", next_ordinal=2, segments=(first, second))
    overlap = _record(2, 1, 2, first.chain_sha256)
    with pytest.raises(JournalIntegrityError, match="ranges"):
        SegmentManifest(peer_id="hub-b", next_ordinal=3, segments=(first, overlap))
    disconnected = _record(2, 2, 2, "a" * 64)
    with pytest.raises(JournalIntegrityError, match="discontinuous"):
        SegmentManifest(peer_id="hub-b", next_ordinal=3, segments=(first, disconnected))


def test_decoder_rejects_tampering_wrong_peer_and_schema_drift():
    manifest = _manifest()
    document = json.loads(manifest.to_bytes())
    document["manifest"]["next_ordinal"] = 99
    with pytest.raises(JournalIntegrityError, match="checksum"):
        decode_manifest(json.dumps(document).encode(), "hub-b")

    with pytest.raises(JournalIntegrityError, match="peer_id"):
        decode_manifest(manifest.to_bytes(), "hub-c")

    document = json.loads(manifest.to_bytes())
    document["extra"] = 1
    with pytest.raises(JournalIntegrityError, match="envelope fields"):
        decode_manifest(json.dumps(document).encode(), "hub-b")

    document = json.loads(manifest.to_bytes())
    document["manifest"]["extra"] = 1
    with pytest.raises(JournalIntegrityError, match="manifest fields"):
        decode_manifest(encode_manifest_envelope(document["manifest"]), "hub-b")

    body = manifest.to_dict()
    body["version"] = 2
    with pytest.raises(JournalIntegrityError, match="unsupported"):
        decode_manifest(encode_manifest_envelope(body), "hub-b")

    body = manifest.to_dict()
    body["segments"] = {}
    with pytest.raises(JournalIntegrityError, match="segments must be a list"):
        decode_manifest(encode_manifest_envelope(body), "hub-b")

    body = manifest.to_dict()
    del body["segments"][0]["event_count"]
    with pytest.raises(JournalIntegrityError, match="record fields"):
        decode_manifest(encode_manifest_envelope(body), "hub-b")


@pytest.mark.parametrize(
    ("raw", "match"),
    [
        (b"{", "invalid JSON"),
        (b'{"manifest":{},"manifest":{},"sha256":"' + b"0" * 64 + b'"}', "repeats field"),
        (b'{"manifest":NaN,"sha256":"' + b"0" * 64 + b'"}', "invalid JSON"),
    ],
)
def test_decoder_rejects_malformed_duplicate_and_nonfinite_json(raw, match):
    with pytest.raises(JournalIntegrityError, match=match):
        decode_manifest(raw, "hub-b")
