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
import os
import stat

import pytest

from synapse_fleet import journal_retention_plan
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_retention_plan import (
    MAX_PRUNE_PLAN_BYTES,
    MAX_PRUNE_PLAN_FILENAMES,
    PrunePlan,
    decode_prune_plan,
    load_prune_plan,
    prune_plan_path,
    prune_quarantine_path,
    write_prune_plan,
    write_prune_plan_at,
)
from synapse_fleet.safe_input_files import UnsafeInputFileError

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


def test_descriptor_plan_writer_refuses_an_existing_real_plan(tmp_path):
    segment_dir = tmp_path / "segments" / "hub-b"
    plan = _plan(filenames=(_FIRST,))
    write_prune_plan(segment_dir, plan)
    descriptor = os.open(segment_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(JournalIntegrityError, match="unfinished"):
            write_prune_plan_at(descriptor, plan)
    finally:
        os.close(descriptor)
    assert load_prune_plan(segment_dir) == plan


def test_plan_reader_stays_bound_to_validated_directory_during_swap(
    tmp_path,
    monkeypatch,
):
    segment_dir = tmp_path / "segments"
    replacement = tmp_path / "replacement"
    original = tmp_path / "original"
    validated = _plan(filenames=(_FIRST,))
    replaced = _plan(filenames=(_SECOND,))
    write_prune_plan(segment_dir, validated)
    write_prune_plan(replacement, replaced)
    real_read = journal_retention_plan.read_owner_only_file_at

    def swap_then_read(directory_descriptor, name, **kwargs):
        segment_dir.rename(original)
        replacement.rename(segment_dir)
        return real_read(directory_descriptor, name, **kwargs)

    monkeypatch.setattr(journal_retention_plan, "read_owner_only_file_at", swap_then_read)

    assert load_prune_plan(segment_dir) == validated
    assert decode_prune_plan(prune_plan_path(segment_dir).read_bytes()) == replaced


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


def test_plan_rejects_excessive_filename_cardinality():
    filenames = tuple(
        f"{value:020d}-{value:020d}-{value:020d}-{value:016x}.jsonl"
        for value in range(1, MAX_PRUNE_PLAN_FILENAMES + 2)
    )

    with pytest.raises(JournalIntegrityError, match="at most 4096"):
        _plan(filenames=filenames)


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
    write_prune_plan(segment_dir, _plan(filenames=(_FIRST,)))

    def fail_plan_read(*_args, **_kwargs):
        raise UnsafeInputFileError("injected plan read refusal")

    monkeypatch.setattr(journal_retention_plan, "read_owner_only_file_at", fail_plan_read)
    with pytest.raises(JournalIntegrityError, match="plan is unreadable"):
        load_prune_plan(segment_dir)


def test_plan_load_wraps_metadata_failure(tmp_path, monkeypatch):
    segment_dir = tmp_path / "segments" / "hub-b"
    segment_dir.mkdir(parents=True, mode=0o700)
    original_stat = os.stat

    def fail_plan_metadata(candidate, **_kwargs):
        if candidate == journal_retention_plan.PRUNE_PLAN_FILE_NAME:
            raise OSError("injected plan metadata refusal")
        return original_stat(candidate, **_kwargs)

    monkeypatch.setattr(journal_retention_plan.os, "stat", fail_plan_metadata)

    with pytest.raises(JournalIntegrityError, match="metadata refusal"):
        load_prune_plan(segment_dir)


def test_plan_encoder_wraps_non_json_value(monkeypatch):
    def reject_json(*_args, **_kwargs):
        raise TypeError("injected non-JSON value")

    monkeypatch.setattr(journal_retention_plan.json, "dumps", reject_json)

    with pytest.raises(JournalIntegrityError, match="not strict JSON"):
        _plan(filenames=(_FIRST,)).to_bytes()


def test_plan_load_refuses_redirected_special_hardlinked_and_oversize_paths(tmp_path):
    segment_dir = tmp_path / "segments" / "hub-b"
    segment_dir.mkdir(parents=True, mode=0o700)
    path = prune_plan_path(segment_dir)
    raw = _plan(filenames=(_FIRST,)).to_bytes()
    victim = tmp_path / "victim.json"
    victim.write_bytes(raw)
    victim.chmod(0o600)
    path.symlink_to(victim)
    with pytest.raises(JournalIntegrityError, match="unavailable"):
        load_prune_plan(segment_dir)

    path.unlink()
    os.mkfifo(path, 0o600)
    with pytest.raises(JournalIntegrityError, match="regular file"):
        load_prune_plan(segment_dir)

    path.unlink()
    os.link(victim, path)
    with pytest.raises(JournalIntegrityError, match="exactly one link"):
        load_prune_plan(segment_dir)

    path.unlink()
    path.write_bytes(raw)
    path.chmod(0o600)
    os.truncate(path, MAX_PRUNE_PLAN_BYTES + 1)
    with pytest.raises(JournalIntegrityError, match="exceeds"):
        load_prune_plan(segment_dir)


def test_plan_load_refuses_redirected_parent(tmp_path):
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    path = prune_plan_path(target)
    path.write_bytes(_plan(filenames=(_FIRST,)).to_bytes())
    path.chmod(0o600)
    redirected = tmp_path / "redirected"
    redirected.symlink_to(target, target_is_directory=True)

    with pytest.raises(JournalIntegrityError, match="not a directory"):
        load_prune_plan(redirected)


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
