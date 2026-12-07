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
from synapse_channel.federation_api.models import (
    JournalInstance,
)

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_manifest import (
    MANIFEST_VERSION,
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
    body["version"] = 3
    del body["min_reader_version"]
    with pytest.raises(JournalIntegrityError, match="unsupported segment manifest version 3"):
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


INSTANCE = JournalInstance(instance="0123456789abcdef" * 2, floor=7)


def _v1_body(manifest):
    """Return the version-one body an older Fleet wrote for ``manifest``."""
    body = manifest.to_dict()
    body["version"] = 1
    del body["min_reader_version"]
    del body["journal_instance"]
    return body


def test_manifest_writes_version_two_with_its_reader_and_binding():
    """A new manifest names its reader and carries the bound instance, or null."""
    unbound = _manifest().to_dict()
    assert MANIFEST_VERSION == 2
    assert unbound["version"] == 2
    assert unbound["min_reader_version"] == 2
    assert unbound["journal_instance"] is None

    bound = SegmentManifest(peer_id="hub-b", journal_instance=INSTANCE)
    assert bound.to_dict()["journal_instance"] == {"instance": INSTANCE.instance, "floor": 7}
    assert decode_manifest(bound.to_bytes(), "hub-b") == bound


def test_append_and_prune_keep_the_bound_instance():
    """Sealing and compaction never drop the binding."""
    first = _record(1, 1, 2)
    second = _record(2, 4, 5, first.chain_sha256)
    bound = SegmentManifest(peer_id="hub-b", journal_instance=INSTANCE).append(first).append(second)
    assert bound.journal_instance == INSTANCE

    pruned, removed = bound.prune_through(first.chain_sha256)
    assert removed == (first,)
    assert pruned.journal_instance == INSTANCE


def test_version_one_manifest_decodes_unbound_and_refuses_new_keys():
    """An older Fleet's manifest still reads, exactly, with no instance."""
    manifest = _manifest()
    decoded = decode_manifest(encode_manifest_envelope(_v1_body(manifest)), "hub-b")
    assert decoded == manifest
    assert decoded.journal_instance is None

    for extra in ("min_reader_version", "journal_instance"):
        body = _v1_body(manifest)
        body[extra] = None if extra == "journal_instance" else 1
        with pytest.raises(JournalIntegrityError, match="segment manifest fields are invalid"):
            decode_manifest(encode_manifest_envelope(body), "hub-b")


def test_version_two_manifest_requires_its_exact_fields_and_declared_reader():
    """Version two is exact: both new keys are required and its reader is two."""
    for missing in ("min_reader_version", "journal_instance"):
        body = _manifest().to_dict()
        del body[missing]
        with pytest.raises(JournalIntegrityError, match="segment manifest fields are invalid"):
            decode_manifest(encode_manifest_envelope(body), "hub-b")

    body = _manifest().to_dict()
    body["min_reader_version"] = 1
    with pytest.raises(JournalIntegrityError, match="must declare min_reader_version 2"):
        decode_manifest(encode_manifest_envelope(body), "hub-b")

    body = _manifest().to_dict()
    body["min_reader_version"] = True
    with pytest.raises(
        JournalIntegrityError, match="min_reader_version must be a positive integer"
    ):
        decode_manifest(encode_manifest_envelope(body), "hub-b")


@pytest.mark.parametrize(
    ("value", "match"),
    [
        ({"instance": "A" * 32, "floor": 0}, "32 lowercase hexadecimal"),
        ({"instance": "a" * 31, "floor": 0}, "32 lowercase hexadecimal"),
        ({"instance": "a" * 32, "floor": -1}, "floor must be an integer"),
        ({"instance": "a" * 32, "floor": 2**63}, "floor must be an integer"),
        ({"instance": "a" * 32, "floor": True}, "floor must be an integer"),
        ({"instance": "a" * 32}, "journal_instance fields are invalid"),
        ({"instance": "a" * 32, "floor": 0, "extra": 1}, "journal_instance fields are invalid"),
        ("a" * 32, "journal_instance fields are invalid"),
    ],
)
def test_manifest_refuses_a_malformed_journal_instance(value, match):
    """Only null or an exact, well-formed instance mapping decodes."""
    body = _manifest().to_dict()
    body["journal_instance"] = value
    with pytest.raises(JournalIntegrityError, match=match):
        decode_manifest(encode_manifest_envelope(body), "hub-b")


def test_manifest_floor_bounds_are_inclusive():
    """Floor zero and the largest SQLite sequence are both valid."""
    for floor in (0, 2**63 - 1):
        manifest = SegmentManifest(
            peer_id="hub-b", journal_instance=JournalInstance(instance="f" * 32, floor=floor)
        )
        assert decode_manifest(manifest.to_bytes(), "hub-b") == manifest


def test_manifest_constructor_refuses_a_foreign_instance_value():
    """The dataclass itself refuses anything but a valid instance or None."""
    with pytest.raises(JournalIntegrityError, match="journal instance or null"):
        SegmentManifest(peer_id="hub-b", journal_instance={"instance": "a" * 32, "floor": 0})


def test_newer_manifest_declaring_this_reader_is_read_as_version_two():
    """A newer writer that declares reader two is read, and rewritten, as version two."""
    bound = SegmentManifest(peer_id="hub-b", journal_instance=INSTANCE).append(_record(1, 1, 2))
    body = bound.to_dict()
    body["version"] = 3
    body["min_reader_version"] = 2
    body["future_hint"] = {"kept": False}

    decoded = decode_manifest(encode_manifest_envelope(body), "hub-b")

    assert decoded == bound
    rewritten = json.loads(decoded.to_bytes())["manifest"]
    assert rewritten["version"] == 2
    assert rewritten["min_reader_version"] == 2
    assert "future_hint" not in rewritten


def test_newer_manifest_needing_a_newer_reader_names_both_versions():
    """A manifest only a newer Fleet can read refuses with the reader it needs."""
    body = _manifest().to_dict()
    body["version"] = 4
    body["min_reader_version"] = 3
    with pytest.raises(
        JournalIntegrityError,
        match=(
            "segment manifest version 4 needs a reader of version 3; this Fleet reads versions 1-2$"
        ),
    ):
        decode_manifest(encode_manifest_envelope(body), "hub-b")


@pytest.mark.parametrize(
    ("version", "reader", "match"),
    [
        (3, 4, "min_reader_version 4 exceeds its version 3"),
        (3, 0, "min_reader_version must be a positive integer"),
        (3, "2", "min_reader_version must be a positive integer"),
        (0, 2, "version must be a positive integer"),
    ],
)
def test_newer_manifest_with_an_impossible_reader_refuses(version, reader, match):
    """A declared reader must be an exact integer no newer than its own version."""
    body = _manifest().to_dict()
    body["version"] = version
    body["min_reader_version"] = reader
    with pytest.raises(JournalIntegrityError, match=match):
        decode_manifest(encode_manifest_envelope(body), "hub-b")


def test_newer_manifest_missing_a_current_field_refuses():
    """A compatible newer manifest must still carry every version-two field."""
    body = _manifest().to_dict()
    body["version"] = 3
    del body["journal_instance"]
    with pytest.raises(JournalIntegrityError, match="segment manifest fields are invalid"):
        decode_manifest(encode_manifest_envelope(body), "hub-b")


def test_manifest_without_a_version_refuses():
    """A body with no version is not a manifest of any readable kind."""
    body = _manifest().to_dict()
    del body["version"]
    with pytest.raises(JournalIntegrityError, match="segment manifest fields are invalid"):
        decode_manifest(encode_manifest_envelope(body), "hub-b")
