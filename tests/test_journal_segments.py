# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for immutable journal segment storage
"""Rotation, legacy compatibility, checksum verification, and fail-closed paths."""

import json
import stat

import pytest

from journal_test_support import (
    event,
    journal_path,
    manifest_path,
    segment_dir,
    segment_paths,
)
from synapse_fleet import journal_segments
from synapse_fleet.journal_codec import JournalIntegrityError, encode_event_batch
from synapse_fleet.journal_manifest import SegmentManifest, SegmentRecord, decode_manifest
from synapse_fleet.journal_manifest_codec import encode_manifest_envelope
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_segments import (
    read_manifest,
    read_segment_state,
    seal_active_segment,
    write_manifest,
)
from synapse_fleet.peer_journal import PeerJournal


def test_event_limit_seals_active_files_and_preserves_legacy_reads(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1_000_000, segment_max_events=2),
    )

    journal.append_events("hub-b", [event(1)])
    assert journal_path(state).exists()
    assert segment_paths(state) == []

    journal.append_events("hub-b", [event(2)])
    first_segment = segment_paths(state)
    assert len(first_segment) == 1
    assert not journal_path(state).exists()
    assert stat.S_IMODE(first_segment[0].stat().st_mode) == 0o400

    journal.append_events("hub-b", [event(3)])
    assert [stored.seq for stored in journal.read_events("hub-b")] == [1, 2, 3]
    assert journal.cursor("hub-b") == 3
    assert journal.peers() == ["hub-b"]
    verified = journal.segment_state("hub-b")
    assert verified.manifest.sealed_last_seq == 2
    assert [stored.seq for stored in verified.active_events] == [3]
    assert verified.oldest_event_at == 1001.0
    assert verified.retained_bytes > 0


def test_byte_limit_and_forced_checkpoint_seal_are_independent(tmp_path):
    byte_state = tmp_path / "byte-state"
    byte_journal = PeerJournal(
        byte_state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10_000),
    )
    byte_journal.append_events("hub-b", [event(1)])
    assert len(segment_paths(byte_state)) == 1

    forced_state = tmp_path / "forced-state"
    forced_journal = PeerJournal(forced_state)
    forced_journal.append_events("hub-b", [event(1)])
    assert segment_paths(forced_state) == []
    sealed = forced_journal.seal_active("hub-b", force=True)
    assert len(sealed.manifest.segments) == 1
    assert sealed.active_events == ()
    assert forced_journal.seal_active("hub-b", force=True) == sealed


def test_existing_unsegmented_journal_remains_readable(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(state)
    raw, _last = encode_event_batch("hub-b", [event(1), event(2)], after_seq=0)
    journal_path(state).write_bytes(raw)
    (state / "cursor" / "hub-b.cursor").write_text("2")

    assert [stored.seq for stored in journal.read_events("hub-b")] == [1, 2]
    assert journal.segment_state("hub-b").manifest.segments == ()
    assert read_manifest(segment_dir(state), "hub-b")[1] == b""


@pytest.mark.parametrize("fault", ["missing", "extra", "mode", "checksum"])
def test_sealed_segment_faults_fail_closed(tmp_path, fault):
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )
    journal.append_events("hub-b", [event(1)])
    path = segment_paths(state)[0]
    if fault == "missing":
        path.unlink()
    elif fault == "extra":
        (segment_dir(state) / "unexpected").write_text("x")
    elif fault == "mode":
        path.chmod(0o600)
    else:
        path.chmod(0o600)
        path.write_bytes(path.read_bytes() + b" ")
        path.chmod(0o400)

    with pytest.raises(JournalIntegrityError):
        journal.read_events("hub-b")


def test_same_length_segment_tampering_reaches_checksum_refusal(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )
    journal.append_events("hub-b", [event(1)])
    path = segment_paths(state)[0]
    data = path.read_bytes()
    path.chmod(0o600)
    path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
    path.chmod(0o400)

    with pytest.raises(JournalIntegrityError, match="checksum changed"):
        journal.read_events("hub-b")


def test_valid_manifest_with_wrong_decoded_event_count_fails_closed(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )
    journal.append_events("hub-b", [event(1)])
    record = SegmentRecord.create(
        ordinal=1,
        first_seq=1,
        last_seq=1,
        event_count=2,
        data=segment_paths(state)[0].read_bytes(),
        previous_chain_sha256=None,
    )
    write_manifest(segment_dir(state), SegmentManifest(peer_id="hub-b").append(record))

    with pytest.raises(JournalIntegrityError, match="metadata disagrees"):
        journal.read_events("hub-b")


@pytest.mark.parametrize("surface", ["manifest-read", "segment-read", "segment-stat"])
def test_metadata_io_failures_are_bounded(tmp_path, monkeypatch, surface):
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )
    journal.append_events("hub-b", [event(1)])
    manifest = manifest_path(state)
    segment = segment_paths(state)[0]
    path_type = type(manifest)
    original_read = path_type.read_bytes
    original_stat = path_type.stat

    def guarded_read(path):
        if (surface == "manifest-read" and path == manifest) or (
            surface == "segment-read" and path == segment
        ):
            raise OSError("injected read refusal")
        return original_read(path)

    def guarded_stat(path, *args, **kwargs):
        if surface == "segment-stat" and path == segment:
            raise OSError("injected stat refusal")
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(path_type, "read_bytes", guarded_read)
    monkeypatch.setattr(path_type, "stat", guarded_stat)
    with pytest.raises(JournalIntegrityError, match="unreadable"):
        journal.read_events("hub-b")


def test_segment_metadata_and_active_overlap_fail_closed(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )
    journal.append_events("hub-b", [event(1)])
    original = manifest_path(state).read_bytes()
    raw = json.loads(original)
    raw["manifest"]["segments"][0]["event_count"] = 2
    manifest_path(state).write_text(json.dumps(raw))
    with pytest.raises(JournalIntegrityError, match="checksum"):
        journal.read_events("hub-b")
    manifest_path(state).write_bytes(original)


def test_active_overlap_is_rejected_after_a_sealed_prefix(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )
    journal.append_events("hub-b", [event(1)])
    raw, _last = encode_event_batch("hub-b", [event(1)], after_seq=0)
    journal_path(state).write_bytes(raw)

    with pytest.raises(JournalIntegrityError, match="overlaps"):
        journal.read_events("hub-b")


def test_seal_refuses_a_preexisting_unlisted_destination(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [event(1)])
    current = journal.segment_state("hub-b")
    record = SegmentRecord.create(
        ordinal=1,
        first_seq=1,
        last_seq=1,
        event_count=1,
        data=current.active_data,
        previous_chain_sha256=None,
    )
    segment_dir(state).mkdir(parents=True)
    (segment_dir(state) / record.filename).write_bytes(b"collision")

    with pytest.raises(JournalIntegrityError, match="unlisted entries"):
        seal_active_segment(
            journal_path(state),
            segment_dir(state),
            "hub-b",
            JournalPolicy(),
            force=True,
        )


def test_rotation_failure_preserves_or_refuses_the_exact_durable_bytes(tmp_path, monkeypatch):
    rename_state = tmp_path / "rename-state"
    rename_journal = PeerJournal(
        rename_state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )

    def fail_rename(*_args, **_kwargs):
        raise JournalIntegrityError("injected rotation rename refusal")

    with monkeypatch.context() as patch:
        patch.setattr(journal_segments, "durable_rename", fail_rename)
        with pytest.raises(JournalIntegrityError, match="rename refusal"):
            rename_journal.append_events("hub-b", [event(1)])
    assert [stored.seq for stored in rename_journal.read_events("hub-b")] == [1]

    manifest_state = tmp_path / "manifest-state"
    manifest_journal = PeerJournal(
        manifest_state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )

    def fail_manifest(*_args, **_kwargs):
        raise JournalIntegrityError("injected rotation manifest refusal")

    with monkeypatch.context() as patch:
        patch.setattr(journal_segments, "write_manifest", fail_manifest)
        with pytest.raises(JournalIntegrityError, match="manifest refusal"):
            manifest_journal.append_events("hub-b", [event(1)])
    assert manifest_journal.cursor("hub-b") == 1
    assert len(segment_paths(manifest_state)) == 1
    with pytest.raises(JournalIntegrityError, match="unlisted entries"):
        manifest_journal.read_events("hub-b")


def test_manifest_decoder_and_file_set_agree_after_multiple_segments(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )
    for seq in range(1, 4):
        journal.append_events("hub-b", [event(seq)])

    manifest = decode_manifest(manifest_path(state).read_bytes(), "hub-b")
    loaded, raw = read_manifest(segment_dir(state), "hub-b")
    assert loaded == manifest
    assert raw == manifest_path(state).read_bytes()
    assert len(manifest.segments) == 3
    assert [record.ordinal for record in manifest.segments] == [1, 2, 3]
    assert [record.last_seq for record in manifest.segments] == [1, 2, 3]
    assert [path.name for path in segment_paths(state)] == [
        record.filename for record in manifest.segments
    ]


def test_reordered_manifest_segments_fail_closed_on_real_files(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )
    journal.append_events("hub-b", [event(1)])
    journal.append_events("hub-b", [event(2)])
    body = json.loads(manifest_path(state).read_bytes())["manifest"]
    body["segments"].reverse()
    manifest_path(state).write_bytes(encode_manifest_envelope(body))

    with pytest.raises(JournalIntegrityError, match="ordinals|chain|reorder"):
        journal.read_events("hub-b")


def test_unexpected_segment_root_file_is_rejected(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(state)
    (state / "journal" / "segments" / "unexpected").write_text("x")
    with pytest.raises(JournalIntegrityError, match="unexpected entry"):
        journal.peers()


def test_segment_directory_read_error_is_bounded(tmp_path, monkeypatch):
    state = tmp_path / "state"
    PeerJournal(state)
    directory = segment_dir(state)
    directory.mkdir()

    def refuse(_path):
        raise OSError("injected directory refusal")

    monkeypatch.setattr(type(directory), "iterdir", refuse)
    with pytest.raises(JournalIntegrityError, match="segment directory"):
        read_segment_state(journal_path(state), directory, "hub-b")
