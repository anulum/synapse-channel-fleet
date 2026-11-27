# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for immutable journal segment storage
"""Rotation, legacy compatibility, checksum verification, and fail-closed paths."""

import json
import os
import stat
from pathlib import Path
from typing import NoReturn

import pytest

from journal_test_support import (
    event,
    journal_path,
    manifest_path,
    segment_dir,
    segment_paths,
)
from synapse_fleet import journal_atomic, journal_segments
from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    durable_unlink,
    ensure_owner_directory,
    open_owner_directory_nofollow,
    seal_read_only,
)
from synapse_fleet.journal_codec import JournalIntegrityError, encode_event_batch
from synapse_fleet.journal_manifest import SegmentManifest, SegmentRecord, decode_manifest
from synapse_fleet.journal_manifest_codec import encode_manifest_envelope
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_segments import (
    MAX_SEALED_SEGMENT_BYTES,
    MAX_SEGMENT_MANIFEST_BYTES,
    read_manifest,
    read_segment_state,
    read_segment_state_at,
    seal_active_segment,
    seal_active_segment_at,
    write_manifest,
)
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.safe_input_files import (
    DEFAULT_MAX_INPUT_FILE_BYTES,
    UnsafeInputFileError,
    read_owner_only_file_at,
    read_owner_only_file_nofollow,
)


def test_public_segment_reader_verifies_sealed_files_on_a_deep_state_path(tmp_path: Path) -> None:
    """Standalone reads retain checksum and event identity beyond Win32's path limit."""
    state = tmp_path / ("deep-state-" + "a" * 70) / ("nested-" + "b" * 70)
    journal = PeerJournal(state, policy=JournalPolicy(segment_max_events=1))
    expected = [event(1), event(2)]
    for stored in expected:
        assert journal.append_events("hub-b", [stored]) == stored.seq
    manifest, before = read_manifest(segment_dir(state), "hub-b")
    files = [segment_dir(state) / record.filename for record in manifest.segments]
    assert len(files) == 2
    assert all(len(str(path)) > 260 for path in files)
    verified = read_segment_state(journal_path(state), segment_dir(state), "hub-b")
    assert verified.events == tuple(expected)
    assert verified.manifest.sealed_last_seq == 2
    assert verified.active_events == ()
    assert read_manifest(segment_dir(state), "hub-b") == (manifest, before)


def test_event_limit_seals_active_files_and_preserves_legacy_reads(tmp_path: Path) -> None:
    """Event limit seals active files and preserves legacy reads."""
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
    assert read_owner_only_file_nofollow(
        first_segment[0],
        label="sealed segment",
        expected_posix_mode=0o400,
        require_single_link=True,
        require_read_only=True,
    )

    journal.append_events("hub-b", [event(3)])
    assert [stored.seq for stored in journal.read_events("hub-b")] == [1, 2, 3]
    assert journal.cursor("hub-b") == 3
    assert journal.peers() == ["hub-b"]
    verified = journal.segment_state("hub-b")
    assert verified.manifest.sealed_last_seq == 2
    assert [stored.seq for stored in verified.active_events] == [3]
    assert verified.oldest_event_at == 1001.0
    assert verified.retained_bytes > 0


def test_byte_limit_and_forced_checkpoint_seal_are_independent(tmp_path: Path) -> None:
    """Byte limit and forced checkpoint seal are independent."""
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


def test_existing_unsegmented_journal_remains_readable(tmp_path: Path) -> None:
    """Existing unsegmented journal remains readable."""
    state = tmp_path / "state"
    journal = PeerJournal(state)
    raw, _last = encode_event_batch("hub-b", [event(1), event(2)], after_seq=0)
    active = journal_path(state)
    atomic_replace_bytes(active, raw, label="legacy journal")
    cursor = state / "cursor" / "hub-b.cursor"
    atomic_replace_bytes(cursor, b"2", label="legacy cursor")

    assert [stored.seq for stored in journal.read_events("hub-b")] == [1, 2]
    assert journal.segment_state("hub-b").manifest.segments == ()
    assert read_manifest(segment_dir(state), "hub-b")[1] == b""


@pytest.mark.parametrize("fault", ["missing", "extra", "mode", "checksum"])
def test_sealed_segment_faults_fail_closed(tmp_path: Path, fault: str) -> None:
    """Sealed segment faults fail closed."""
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )
    journal.append_events("hub-b", [event(1)])
    path = segment_paths(state)[0]
    before = path.read_bytes()
    if fault == "missing":
        durable_unlink(path, label="sealed segment")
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
    if fault == "mode":
        assert path.read_bytes() == before
        seal_read_only(path, label="sealed segment")
        assert journal.read_events("hub-b") == [event(1)]


def test_same_length_segment_tampering_reaches_checksum_refusal(tmp_path: Path) -> None:
    """Same length segment tampering reaches checksum refusal."""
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


def test_valid_manifest_with_wrong_decoded_event_count_fails_closed(tmp_path: Path) -> None:
    """Valid manifest with wrong decoded event count fails closed."""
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


@pytest.mark.parametrize("surface", ["manifest-read", "segment-read"])
def test_metadata_io_failures_are_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, surface: str
) -> None:
    """Metadata IO failures are bounded."""
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )
    journal.append_events("hub-b", [event(1)])
    manifest = manifest_path(state)
    segment = segment_paths(state)[0]
    original_read = read_owner_only_file_nofollow
    original_read_at = read_owner_only_file_at

    def guarded_read(
        path: Path,
        *,
        label: str,
        max_bytes: int = DEFAULT_MAX_INPUT_FILE_BYTES,
        expected_posix_mode: int | None = None,
        require_single_link: bool = False,
        require_read_only: bool = False,
    ) -> bytes:
        """Refuse the selected segment and delegate other protected path reads."""
        if surface == "segment-read" and path == segment:
            raise UnsafeInputFileError("injected descriptor refusal")
        return original_read(
            path,
            label=label,
            max_bytes=max_bytes,
            expected_posix_mode=expected_posix_mode,
            require_single_link=require_single_link,
            require_read_only=require_read_only,
        )

    def guarded_read_at(
        directory_descriptor: int,
        name: str,
        *,
        label: str,
        max_bytes: int = DEFAULT_MAX_INPUT_FILE_BYTES,
        expected_posix_mode: int | None = None,
        require_single_link: bool = False,
        require_read_only: bool = False,
    ) -> bytes:
        """Refuse selected metadata while preserving descriptor-relative reads."""
        if (surface == "manifest-read" and name == manifest.name) or (
            surface == "segment-read" and name == segment.name
        ):
            raise UnsafeInputFileError("injected descriptor refusal")
        return original_read_at(
            directory_descriptor,
            name,
            label=label,
            max_bytes=max_bytes,
            expected_posix_mode=expected_posix_mode,
            require_single_link=require_single_link,
            require_read_only=require_read_only,
        )

    monkeypatch.setattr(journal_segments, "read_owner_only_file_nofollow", guarded_read)
    monkeypatch.setattr(journal_segments, "read_owner_only_file_at", guarded_read_at)
    with pytest.raises(JournalIntegrityError, match="unreadable"):
        journal.read_events("hub-b")


def test_path_compatibility_segment_reader_wraps_leaf_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Path compatibility segment reader wraps leaf failure."""
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )
    journal.append_events("hub-b", [event(1)])
    segment = segment_paths(state)[0]
    real_read = read_owner_only_file_nofollow

    def fail_segment(
        path: Path,
        *,
        label: str,
        max_bytes: int = DEFAULT_MAX_INPUT_FILE_BYTES,
        expected_posix_mode: int | None = None,
        require_single_link: bool = False,
        require_read_only: bool = False,
    ) -> bytes:
        """Refuse the selected segment through the path compatibility reader."""
        if path == segment:
            raise UnsafeInputFileError("injected path compatibility refusal")
        return real_read(
            path,
            label=label,
            max_bytes=max_bytes,
            expected_posix_mode=expected_posix_mode,
            require_single_link=require_single_link,
            require_read_only=require_read_only,
        )

    monkeypatch.setattr(journal_segments, "read_owner_only_file_nofollow", fail_segment)

    with pytest.raises(JournalIntegrityError, match="path compatibility refusal"):
        read_segment_state(journal_path(state), segment_dir(state), "hub-b")


def test_root_relative_segment_reader_accepts_missing_segment_tree(tmp_path: Path) -> None:
    """Root relative segment reader accepts missing segment tree."""
    state = tmp_path / "state"
    ensure_owner_directory(state, label="Fleet state directory")
    ensure_owner_directory(state / "journal", label="journal directory")
    state_descriptor = open_owner_directory_nofollow(
        state,
        label="Fleet state directory",
    )
    assert state_descriptor is not None
    try:
        snapshot = read_segment_state_at(state_descriptor, "hub-b")
    finally:
        os.close(state_descriptor)

    assert snapshot.events == ()
    assert snapshot.tail == 0


def test_manifest_reader_stays_bound_to_validated_directory_during_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Manifest reader stays bound to validated directory during swap."""
    directory = tmp_path / "segments"
    replacement = tmp_path / "replacement"
    original = tmp_path / "original"
    validated = SegmentManifest(peer_id="hub-b")
    replacement_record = SegmentRecord.create(
        ordinal=1,
        first_seq=1,
        last_seq=1,
        event_count=1,
        data=b"replacement",
        previous_chain_sha256=None,
    )
    replaced = SegmentManifest(peer_id="hub-b").append(replacement_record)
    write_manifest(directory, validated)
    write_manifest(replacement, replaced)
    real_read = read_owner_only_file_at

    def swap_then_read(
        directory_descriptor: int,
        name: str,
        *,
        label: str,
        max_bytes: int = DEFAULT_MAX_INPUT_FILE_BYTES,
        expected_posix_mode: int | None = None,
        require_single_link: bool = False,
        require_read_only: bool = False,
    ) -> bytes:
        """Replace the configured path before reading from the held original."""
        directory.rename(original)
        replacement.rename(directory)
        return real_read(
            directory_descriptor,
            name,
            label=label,
            max_bytes=max_bytes,
            expected_posix_mode=expected_posix_mode,
            require_single_link=require_single_link,
            require_read_only=require_read_only,
        )

    monkeypatch.setattr(journal_segments, "read_owner_only_file_at", swap_then_read)

    loaded, _raw = read_manifest(directory, "hub-b")

    assert loaded == validated
    assert (
        decode_manifest((directory / journal_segments.MANIFEST_FILE_NAME).read_bytes(), "hub-b")
        == replaced
    )


def test_manifest_metadata_failure_is_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Manifest metadata failure is bounded."""
    manifest = manifest_path(tmp_path)
    manifest.parent.mkdir(parents=True, mode=0o700)
    original_stat = os.stat

    def refuse_target(
        path: int | str | os.PathLike[str],
        *,
        dir_fd: int | None = None,
        follow_symlinks: bool = True,
    ) -> os.stat_result:
        """Refuse the selected metadata operation without changing its arguments."""
        if path == journal_segments.MANIFEST_FILE_NAME:
            raise OSError("injected manifest metadata refusal")
        return original_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(os, "stat", refuse_target)

    with pytest.raises(JournalIntegrityError, match="segment manifest for 'hub-b' is unreadable"):
        read_manifest(manifest.parent, "hub-b")


@pytest.mark.parametrize("failure", ["metadata", "mode"])
def test_segment_directory_metadata_and_mode_failures_are_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    """Segment directory metadata and mode failures are bounded."""
    directory = segment_dir(tmp_path)
    directory.mkdir(parents=True, mode=0o700)
    if failure == "metadata":

        def refuse_target(*_args: object, **_kwargs: object) -> NoReturn:
            """Refuse the selected metadata operation without changing its arguments."""
            raise JournalIntegrityError("injected segment-directory metadata refusal")

        monkeypatch.setattr(journal_segments, "open_owner_directory_nofollow", refuse_target)
        match = "metadata refusal"
    else:
        directory.chmod(0o755)
        match = "effective-user-owned mode 0700"

    with pytest.raises(JournalIntegrityError, match=match):
        read_manifest(directory, "hub-b")


def test_segment_directory_without_secure_traversal_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Segment directory without secure traversal fails closed."""
    directory = segment_dir(tmp_path)
    directory.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(journal_atomic, "_DIRECTORY_NOFOLLOW", 0)

    with pytest.raises(JournalIntegrityError, match="cannot open segment directory for 'hub-b'"):
        read_manifest(directory, "hub-b")


def test_manifest_reader_refuses_redirected_special_wrong_mode_and_oversize_paths(
    tmp_path: Path,
) -> None:
    """Manifest reader refuses redirected special wrong mode and oversize paths."""
    manifest = manifest_path(tmp_path)
    manifest.parent.mkdir(parents=True, mode=0o700)
    raw = SegmentManifest(peer_id="hub-b").to_bytes()
    victim = tmp_path / "victim.json"
    victim.write_bytes(raw)
    victim.chmod(0o600)
    manifest.symlink_to(victim)
    with pytest.raises(JournalIntegrityError, match="unavailable"):
        read_manifest(manifest.parent, "hub-b")

    manifest.unlink()
    os.mkfifo(manifest, 0o600)
    with pytest.raises(JournalIntegrityError, match="regular file"):
        read_manifest(manifest.parent, "hub-b")

    manifest.unlink()
    manifest.write_bytes(raw)
    manifest.chmod(0o400)
    with pytest.raises(JournalIntegrityError, match="mode must be 0600"):
        read_manifest(manifest.parent, "hub-b")

    manifest.chmod(0o600)
    os.truncate(manifest, MAX_SEGMENT_MANIFEST_BYTES + 1)
    with pytest.raises(JournalIntegrityError, match="exceeds"):
        read_manifest(manifest.parent, "hub-b")


def test_manifest_reader_refuses_redirected_parent(tmp_path: Path) -> None:
    """Manifest reader refuses redirected parent."""
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    manifest = target / journal_segments.MANIFEST_FILE_NAME
    manifest.write_bytes(SegmentManifest(peer_id="hub-b").to_bytes())
    manifest.chmod(0o600)
    redirected = tmp_path / "redirected"
    redirected.symlink_to(target, target_is_directory=True)

    with pytest.raises(JournalIntegrityError, match="not a directory"):
        read_manifest(redirected, "hub-b")


def test_empty_redirected_segment_directory_is_refused(tmp_path: Path) -> None:
    """Empty redirected segment directory is refused."""
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    redirected = tmp_path / "redirected"
    redirected.symlink_to(target, target_is_directory=True)

    with pytest.raises(JournalIntegrityError, match="not a directory"):
        read_segment_state(tmp_path / "missing-active.jsonl", redirected, "hub-b")


def test_sealed_segment_reader_refuses_symlink_hardlink_and_oversize_paths(tmp_path: Path) -> None:
    """Sealed segment reader refuses symlink hardlink and oversize paths."""
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )
    journal.append_events("hub-b", [event(1)])
    segment = segment_paths(state)[0]
    raw = segment.read_bytes()
    victim = tmp_path / "victim.jsonl"
    atomic_replace_bytes(victim, raw, label="victim segment")
    seal_read_only(victim, label="victim segment")

    durable_unlink(segment, label="sealed segment")
    segment.symlink_to(victim)
    with pytest.raises(JournalIntegrityError, match="unavailable"):
        journal.read_events("hub-b")

    segment.unlink()
    os.link(victim, segment)
    with pytest.raises(JournalIntegrityError, match="exactly one link"):
        journal.read_events("hub-b")

    segment.chmod(0o600)
    segment.unlink()
    atomic_replace_bytes(segment, raw, label="sealed segment")
    os.truncate(segment, MAX_SEALED_SEGMENT_BYTES + 1)
    seal_read_only(segment, label="sealed segment")
    with pytest.raises(JournalIntegrityError, match="exceeds"):
        journal.read_events("hub-b")


def test_segment_metadata_and_active_overlap_fail_closed(tmp_path: Path) -> None:
    """Segment metadata and active overlap fail closed."""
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


def test_active_overlap_is_rejected_after_a_sealed_prefix(tmp_path: Path) -> None:
    """Active overlap is rejected after a sealed prefix."""
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )
    journal.append_events("hub-b", [event(1)])
    raw, _last = encode_event_batch("hub-b", [event(1)], after_seq=0)
    active = journal_path(state)
    atomic_replace_bytes(active, raw, label="overlapping active journal")

    with pytest.raises(JournalIntegrityError, match="overlaps"):
        journal.read_events("hub-b")


def test_seal_refuses_a_preexisting_unlisted_destination(tmp_path: Path) -> None:
    """Seal refuses a preexisting unlisted destination."""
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
    ensure_owner_directory(segment_dir(state), label="segment directory")
    atomic_replace_bytes(
        segment_dir(state) / record.filename, b"collision", label="collision segment"
    )

    with pytest.raises(JournalIntegrityError, match="unlisted entries"):
        seal_active_segment(
            journal_path(state),
            segment_dir(state),
            "hub-b",
            JournalPolicy(),
            force=True,
        )


def test_rotation_failure_preserves_or_refuses_the_exact_durable_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rotation failure preserves or refuses the exact durable bytes."""
    rename_state = tmp_path / "rename-state"
    rename_journal = PeerJournal(
        rename_state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )

    def fail_rename(*_args: object, **_kwargs: object) -> NoReturn:
        """Raise a rotation refusal before committing the manifest."""
        raise JournalIntegrityError("injected rotation rename refusal")

    with monkeypatch.context() as patch:
        patch.setattr(journal_segments, "durable_rename_at", fail_rename)
        with pytest.raises(JournalIntegrityError, match="rename refusal"):
            rename_journal.append_events("hub-b", [event(1)])
    assert [stored.seq for stored in rename_journal.read_events("hub-b")] == [1]

    manifest_state = tmp_path / "manifest-state"
    manifest_journal = PeerJournal(
        manifest_state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=10),
    )

    def fail_manifest(*_args: object, **_kwargs: object) -> NoReturn:
        """Refuse the manifest commit after a durable segment rename."""
        raise JournalIntegrityError("injected rotation manifest refusal")

    with monkeypatch.context() as patch:
        patch.setattr(journal_segments, "atomic_replace_bytes_at", fail_manifest)
        with pytest.raises(JournalIntegrityError, match="manifest refusal"):
            manifest_journal.append_events("hub-b", [event(1)])
    assert manifest_journal.cursor("hub-b") == 1
    assert len(segment_paths(manifest_state)) == 1
    with pytest.raises(JournalIntegrityError, match="unlisted entries"):
        manifest_journal.read_events("hub-b", recover=False)
    assert [stored.seq for stored in manifest_journal.read_events("hub-b")] == [1]


def test_descriptor_relative_seal_returns_empty_and_rejects_destination_races(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Descriptor relative seal returns empty and rejects destination races."""
    state = tmp_path / "state"
    journal = PeerJournal(state)
    root_descriptor = open_owner_directory_nofollow(
        state,
        label="Fleet state directory",
    )
    assert root_descriptor is not None
    try:
        assert not seal_active_segment_at(
            root_descriptor,
            "hub-b",
            JournalPolicy(),
            force=True,
        ).active_events
    finally:
        os.close(root_descriptor)
    journal.append_events("hub-b", [event(1)])
    root_descriptor = open_owner_directory_nofollow(
        state,
        label="Fleet state directory",
    )
    assert root_descriptor is not None
    real_stat = os.stat

    def destination_refusal(
        candidate: int | str | os.PathLike[str],
        *,
        dir_fd: int | None = None,
        follow_symlinks: bool = True,
    ) -> os.stat_result:
        """Refuse metadata for a prospective sealed destination."""
        if (
            isinstance(candidate, str)
            and candidate.endswith(".jsonl")
            and candidate != "hub-b.jsonl"
        ):
            raise OSError("injected destination refusal")
        return real_stat(candidate, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(os, "stat", destination_refusal)
            with pytest.raises(JournalIntegrityError, match="cannot inspect segment destination"):
                seal_active_segment_at(
                    root_descriptor,
                    "hub-b",
                    JournalPolicy(),
                    force=True,
                )

        def destination_exists(
            candidate: int | str | os.PathLike[str],
            *,
            dir_fd: int | None = None,
            follow_symlinks: bool = True,
        ) -> os.stat_result:
            """Report a colliding sealed destination while delegating other metadata."""
            if (
                isinstance(candidate, str)
                and candidate.endswith(".jsonl")
                and candidate != "hub-b.jsonl"
            ):
                return os.stat_result((stat.S_IFREG | 0o400, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            return real_stat(candidate, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

        with monkeypatch.context() as patch:
            patch.setattr(os, "stat", destination_exists)
            with pytest.raises(JournalIntegrityError, match="destination already exists"):
                seal_active_segment_at(
                    root_descriptor,
                    "hub-b",
                    JournalPolicy(),
                    force=True,
                )
    finally:
        os.close(root_descriptor)


def test_path_seal_below_threshold_keeps_active_suffix(tmp_path: Path) -> None:
    """Path seal below threshold keeps active suffix."""
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [event(1)])

    result = seal_active_segment(
        journal_path(state),
        segment_dir(state),
        "hub-b",
        JournalPolicy(),
    )

    assert [stored.seq for stored in result.active_events] == [1]
    assert segment_paths(state) == []


def test_forced_descriptor_seal_stays_on_held_root_after_replacement(tmp_path: Path) -> None:
    """Forced descriptor seal stays on held root after replacement."""
    state = tmp_path / "state"
    replacement = tmp_path / "replacement"
    original_tree = tmp_path / "validated-original-tree"
    PeerJournal(state).append_events("hub-b", [event(1)])
    PeerJournal(replacement).append_events("hub-b", [event(9)])
    root_descriptor = open_owner_directory_nofollow(
        state,
        label="Fleet state directory",
    )
    assert root_descriptor is not None
    try:
        if os.name == "nt":
            with pytest.raises(PermissionError) as denied:
                state.rename(original_tree)
            assert getattr(denied.value, "winerror", None) == 32
        else:
            state.rename(original_tree)
            replacement.rename(state)
        sealed = seal_active_segment_at(
            root_descriptor,
            "hub-b",
            JournalPolicy(),
            force=True,
        )
    finally:
        os.close(root_descriptor)

    if os.name == "nt":
        assert len(segment_paths(state)) == 1
        assert segment_paths(replacement) == []
        state.rename(original_tree)
        replacement.rename(state)
    assert [stored.seq for stored in sealed.events] == [1]
    assert len(segment_paths(original_tree)) == 1
    assert segment_paths(state) == []
    assert [stored.seq for stored in PeerJournal(state).read_events("hub-b")] == [9]


def test_manifest_decoder_and_file_set_agree_after_multiple_segments(tmp_path: Path) -> None:
    """Manifest decoder and file set agree after multiple segments."""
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


def test_reordered_manifest_segments_fail_closed_on_real_files(tmp_path: Path) -> None:
    """Reordered manifest segments fail closed on real files."""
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


def test_unexpected_segment_root_file_is_rejected(tmp_path: Path) -> None:
    """Unexpected segment root file is rejected."""
    state = tmp_path / "state"
    journal = PeerJournal(state)
    (state / "journal" / "segments" / "unexpected").write_text("x")
    with pytest.raises(JournalIntegrityError, match="unexpected entry"):
        journal.peers()


def test_segment_directory_read_error_is_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Segment directory read error is bounded."""
    state = tmp_path / "state"
    PeerJournal(state)
    directory = segment_dir(state)
    directory.mkdir(mode=0o700)

    def refuse(_descriptor: int) -> NoReturn:
        """Raise an enumeration error on the selected held directory."""
        raise OSError("injected directory refusal")

    monkeypatch.setattr(journal_segments, "names_at", refuse)
    with pytest.raises(JournalIntegrityError, match="segment directory"):
        read_segment_state(journal_path(state), directory, "hub-b")
