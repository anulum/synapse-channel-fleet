# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — durable journal-prune plan tests
"""Strict plan codec, owner-only persistence, and unsafe-input refusal."""

import hashlib
import json
import stat

import pytest

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_retention_plan import (
    PrunePlan,
    decode_prune_plan,
    load_prune_plan,
    prune_plan_path,
    prune_quarantine_path,
    write_prune_plan,
)

_FIRST = "00000000000000000001-00000000000000000001-00000000000000000001-0123456789abcdef.jsonl"
_SECOND = "00000000000000000002-00000000000000000002-00000000000000000002-fedcba9876543210.jsonl"


def _plan(**changes):
    values = {
        "peer_id": "hub-b",
        "source_manifest_sha256": "a" * 64,
        "target_manifest_sha256": "b" * 64,
        "filenames": (_FIRST, _SECOND),
    }
    values.update(changes)
    return PrunePlan(**values)


def _encode_plan_body(body):
    body_bytes = json.dumps(
        body,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")
    envelope = {"plan": body, "sha256": hashlib.sha256(body_bytes).hexdigest()}
    return json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode()


def test_plan_round_trip_and_owner_only_atomic_persistence(tmp_path):
    segment_dir = tmp_path / "segments" / "hub-b"
    plan = PrunePlan.create(
        peer_id="hub-b",
        source_manifest=b"source",
        target_manifest=b"target",
        filenames=(_FIRST,),
    )

    path = write_prune_plan(segment_dir, plan)

    assert path == prune_plan_path(segment_dir)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert decode_prune_plan(plan.to_bytes()) == plan
    assert load_prune_plan(segment_dir) == plan
    assert prune_quarantine_path(segment_dir).name == ".prune-quarantine-v1"
    with pytest.raises(JournalIntegrityError, match="unfinished"):
        write_prune_plan(segment_dir, plan)


@pytest.mark.parametrize(
    ("changes", "match"),
    [
        ({"peer_id": "../escape"}, "peer_id"),
        ({"source_manifest_sha256": "bad"}, "source manifest"),
        ({"target_manifest_sha256": "bad"}, "target manifest"),
        ({"target_manifest_sha256": "a" * 64}, "must differ"),
        ({"filenames": ()}, "non-empty tuple"),
        ({"filenames": (_FIRST, _FIRST)}, "unique"),
        ({"filenames": (_SECOND, _FIRST)}, "canonical order"),
        ({"filenames": ("../escape",)}, "not canonical"),
    ],
)
def test_plan_rejects_invalid_identity_digests_and_file_sets(changes, match):
    with pytest.raises(JournalIntegrityError, match=match):
        _plan(**changes)


def test_plan_load_rejects_wrong_mode_and_missing_is_none(tmp_path):
    segment_dir = tmp_path / "segments" / "hub-b"
    assert load_prune_plan(segment_dir) is None
    path = write_prune_plan(segment_dir, _plan(filenames=(_FIRST,)))
    path.chmod(0o644)
    with pytest.raises(JournalIntegrityError, match="mode must be 0600"):
        load_prune_plan(segment_dir)


def test_plan_decoder_rejects_tampering_schema_and_version(tmp_path):
    plan = _plan(filenames=(_FIRST,))
    document = json.loads(plan.to_bytes())
    document["plan"]["peer_id"] = "hub-c"
    with pytest.raises(JournalIntegrityError, match="checksum"):
        decode_prune_plan(json.dumps(document).encode())

    with pytest.raises(JournalIntegrityError, match="envelope fields"):
        decode_prune_plan(b'{"plan":{},"sha256":"0","extra":1}')

    document = json.loads(plan.to_bytes())
    document["plan"]["version"] = 2
    with pytest.raises(JournalIntegrityError, match="unsupported"):
        decode_prune_plan(_encode_plan_body(document["plan"]))

    body = plan.to_dict()
    body["extra"] = 1
    with pytest.raises(JournalIntegrityError, match="plan fields"):
        decode_prune_plan(_encode_plan_body(body))

    body = plan.to_dict()
    body["filenames"] = "not-a-list"
    with pytest.raises(JournalIntegrityError, match="filenames must be a list"):
        decode_prune_plan(_encode_plan_body(body))


def test_plan_load_wraps_filesystem_read_failure(tmp_path, monkeypatch):
    segment_dir = tmp_path / "segments" / "hub-b"
    path = write_prune_plan(segment_dir, _plan(filenames=(_FIRST,)))
    path_type = type(path)
    original_read = path_type.read_bytes

    def fail_plan_read(candidate):
        if candidate == path:
            raise OSError("injected plan read refusal")
        return original_read(candidate)

    monkeypatch.setattr(path_type, "read_bytes", fail_plan_read)
    with pytest.raises(JournalIntegrityError, match="plan is unreadable"):
        load_prune_plan(segment_dir)


@pytest.mark.parametrize(
    ("raw", "match"),
    [
        (b"{", "invalid JSON"),
        (b'{"plan":{},"plan":{},"sha256":"0"}', "repeats field"),
        (b'{"plan":NaN,"sha256":"0"}', "invalid JSON"),
    ],
)
def test_plan_decoder_rejects_malformed_duplicate_and_nonfinite_json(raw, match):
    with pytest.raises(JournalIntegrityError, match=match):
        decode_prune_plan(raw)
