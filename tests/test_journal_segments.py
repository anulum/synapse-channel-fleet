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
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import NoReturn

import pytest

from hang_guard import HANG_GUARD_SECONDS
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
    read_manifest_at,
    read_segment_state,
    read_segment_state_at,
    seal_active_segment,
    seal_active_segment_at,
    write_manifest,
)
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.safe_input_files import read_owner_only_file_nofollow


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
def test_metadata_io_failures_are_bounded(tmp_path: Path, surface: str) -> None:
    """Refuse a second hard link to either journal leaf, then read the original."""
    state = tmp_path / "state"
    journal = PeerJournal(state, policy=JournalPolicy(segment_max_events=1))
    journal.append_events("hub-b", [event(1)])
    leaf = manifest_path(state) if surface == "manifest-read" else segment_paths(state)[0]
    before = leaf.read_bytes()
    alias = tmp_path / "other-link"
    os.link(leaf, alias)
    with pytest.raises(JournalIntegrityError, match="is unreadable: .*exactly one link"):
        journal.read_events("hub-b", recover=False)
    assert leaf.read_bytes() == alias.read_bytes() == before
    alias.unlink()
    assert journal.read_events("hub-b", recover=False) == [event(1)]


def test_path_compatibility_segment_reader_wraps_leaf_failure(tmp_path: Path) -> None:
    """Reject a writable sealed segment through the path reader and verify repair."""
    state = tmp_path / "state"
    journal = PeerJournal(state, policy=JournalPolicy(segment_max_events=1))
    journal.append_events("hub-b", [event(1)])
    segment = segment_paths(state)[0]
    before = segment.read_bytes()
    segment.chmod(0o600)
    with pytest.raises(JournalIntegrityError, match="sealed segment .* is unreadable"):
        read_segment_state(journal_path(state), segment_dir(state), "hub-b")
    assert segment.read_bytes() == before
    segment.chmod(0o400)
    assert read_segment_state(journal_path(state), segment_dir(state), "hub-b").events == (
        event(1),
    )


@pytest.mark.parametrize("standalone", [False, True])
def test_unlisted_entries_report_one_name_without_mutating_the_directory(
    tmp_path: Path, standalone: bool
) -> None:
    """Bound errors for an unexpected directory listing on both public read paths."""
    state = tmp_path / "state"
    journal = PeerJournal(state, policy=JournalPolicy(segment_max_events=1))
    journal.append_events("hub-b", [event(1)])
    directory = segment_dir(state)
    extras = {f"extra-{n:03d}\n" for n in range(128)}
    for name in extras:
        (directory / name).touch()
    before = {path.name: path.read_bytes() for path in directory.iterdir()}
    with pytest.raises(JournalIntegrityError, match="has unlisted entries: ") as exc:
        if standalone:
            read_segment_state(journal_path(state), directory, "hub-b")
        else:
            journal.segment_state("hub-b", recover=False)
    reported = str(exc.value).split("has unlisted entries: ")[1]
    assert reported in {f"extra-{n:03d}\\n" for n in range(128)}
    assert {path.name: path.read_bytes() for path in directory.iterdir()} == before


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


def _trace_segment_read(tmp_path: Path, state: Path, operation: str) -> None:
    """Change the real filesystem or descriptor limit during the manifest close."""
    import resource

    trace = tmp_path / "read.trace"
    pid_file = tmp_path / "reader.pid"
    child = """
import os, resource, sys
from pathlib import Path
from synapse_fleet.journal_segments import read_segment_state, read_manifest
from synapse_fleet.journal_codec import JournalIntegrityError

directory, active, pid_file = map(Path, sys.argv[1:4])
operation, filename = sys.argv[4:]
limits = resource.getrlimit(resource.RLIMIT_NOFILE)
pid_file.write_text(str(os.getpid()))
try:
    if operation == "manifest":
        manifest, _ = read_manifest(directory, "hub-b")
        assert manifest.segments[0].filename == filename
    else:
        snapshot = read_segment_state(active, directory, "hub-b")
        assert operation == "segments"
        assert [row.payload["generation"] for row in snapshot.events] == ["original"]
except JournalIntegrityError as exc:
    assert operation == "listing", str(exc)
    assert str(exc) == "segment directory for 'hub-b' is unreadable", str(exc)
finally:
    resource.setrlimit(resource.RLIMIT_NOFILE, limits)
"""
    directory = segment_dir(state)
    process = subprocess.Popen(
        [
            "strace",
            "-qq",
            "-P",
            str(manifest_path(state)),
            "-o",
            str(trace),
            "-e",
            "trace=read,close",
            "-e",
            "inject=close:delay_exit=3s:when=1",
            sys.executable,
            "-c",
            child,
            str(directory),
            str(journal_path(state)),
            str(pid_file),
            operation,
            segment_paths(state)[0].name,
        ],
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while True:
            observed = trace.read_text() if trace.exists() else ""
            opened = re.search(r"read\((\d+),", observed)
            if opened:
                break
            assert process.poll() is None and time.monotonic() < deadline
            time.sleep(0.005)
        pid = int(pid_file.read_text())
        assert os.getpgid(pid) == process.pid
        # Moving the path before close would remove it from strace's path filter.
        descriptor = Path(f"/proc/{pid}/fd/{opened[1]}")
        while descriptor.is_symlink():
            assert process.poll() is None and time.monotonic() < deadline
            time.sleep(0.005)
        assert process.poll() is None
        if operation == "listing":
            _, hard = resource.prlimit(pid, resource.RLIMIT_NOFILE)
            resource.prlimit(pid, resource.RLIMIT_NOFILE, (3, hard))
        else:
            directory.rename(tmp_path / "retired")
            segment_dir(tmp_path / "replacement").rename(directory)
        _, stderr = process.communicate(timeout=HANG_GUARD_SECONDS)
        assert process.returncode == 0, stderr
        assert "DELAYED" in trace.read_text()
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate(timeout=HANG_GUARD_SECONDS)


@pytest.mark.parametrize("operation", ["manifest", "segments"])
def test_manifest_reader_stays_bound_to_validated_directory_during_swap(
    tmp_path: Path, operation: str
) -> None:
    """Keep the original manifest and sealed bytes together through a directory swap."""
    state = tmp_path / "original"
    for generation in ("original", "replacement"):
        journal = PeerJournal(tmp_path / generation, policy=JournalPolicy(segment_max_events=1))
        journal.append_events("hub-b", [event(1, payload={"generation": generation})])
    before = manifest_path(state).read_bytes()
    replacement = manifest_path(tmp_path / "replacement").read_bytes()
    assert before != replacement
    _trace_segment_read(tmp_path, state, operation)
    assert read_manifest(tmp_path / "retired", "hub-b")[1] == before
    assert manifest_path(state).read_bytes() == replacement
    current = read_segment_state(journal_path(state), segment_dir(state), "hub-b")
    assert current.events == (event(1, payload={"generation": "replacement"}),)


def test_manifest_metadata_failure_is_bounded(tmp_path: Path) -> None:
    """Hold a valid directory while search permission is lost and restored."""
    directory = segment_dir(tmp_path)
    manifest = SegmentManifest(peer_id="hub-b")
    write_manifest(directory, manifest)
    descriptor = open_owner_directory_nofollow(directory, label="peer directory")
    assert descriptor is not None
    try:
        directory.chmod(0o600)
        with pytest.raises(
            JournalIntegrityError, match="segment manifest for 'hub-b' is unreadable"
        ):
            read_manifest_at(descriptor, "hub-b")
        directory.chmod(0o700)
        assert read_manifest_at(descriptor, "hub-b") == (manifest, manifest.to_bytes())
    finally:
        directory.chmod(0o700)
        os.close(descriptor)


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


def test_descriptor_relative_seal_returns_empty(tmp_path: Path) -> None:
    """A forced seal does not create a segment when the journal is empty."""
    state = tmp_path / "state"
    PeerJournal(state)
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


def test_segment_directory_read_error_is_bounded(tmp_path: Path) -> None:
    """Refuse an actual directory enumeration failure and permit a fresh read."""
    state = tmp_path / "state"
    journal = PeerJournal(state, policy=JournalPolicy(segment_max_events=1))
    journal.append_events("hub-b", [event(1)])
    _trace_segment_read(tmp_path, state, "listing")
    assert read_segment_state(journal_path(state), segment_dir(state), "hub-b").events == (
        event(1),
    )
