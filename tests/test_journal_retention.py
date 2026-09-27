# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — explicit checkpoint-proven journal retention tests
"""Real prune transactions, fail-closed refusal, and crash recovery."""

import json
import os
import signal
import subprocess  # nosec B404
import sys
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import NoReturn

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent

from journal_test_support import manifest_path, segment_dir, segment_paths
from synapse_fleet import journal_retention
from synapse_fleet.journal_atomic import atomic_replace_bytes_at, durable_unlink
from synapse_fleet.journal_checkpoint import JournalCheckpoint, checkpoint_path
from synapse_fleet.journal_codec import JournalIntegrityError, encode_event_batch
from synapse_fleet.journal_lock import StateRootDetached
from synapse_fleet.journal_manifest import SegmentManifest, SegmentRecord
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_retention import prune_before_checkpoint, recover_prune
from synapse_fleet.journal_retention_plan import (
    MAX_PRUNE_PLAN_FILENAMES,
    PrunePlan,
    prune_plan_path,
    prune_quarantine_path,
    write_prune_plan,
)
from synapse_fleet.journal_segments import (
    MANIFEST_FILE_NAME,
    SegmentState,
    _read_manifest_at,
    read_manifest,
    read_segment_state,
    read_segment_state_at,
    write_manifest,
)
from synapse_fleet.journal_storage import replace_cursor
from synapse_fleet.peer_journal import PeerJournal


def _event(seq: int) -> StoredEvent:
    return StoredEvent(
        seq,
        1000.0 + seq,
        EventKind.LEDGER_TASK,
        {"task_id": "task", "status": f"s{seq}"},
    )


def _segmented_journal(tmp_path: Path) -> tuple[Path, PeerJournal, JournalCheckpoint]:
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1_000_000, segment_max_events=1),
    )
    journal.append_events("hub-b", [_event(1)])
    journal.append_events("hub-b", [_event(2)])
    checkpoint = journal.create_checkpoint(clock=lambda: 2000.0)
    return state, journal, checkpoint


def _leave_source_transaction(tmp_path: Path) -> tuple[Path, PeerJournal, JournalCheckpoint]:
    state, journal, checkpoint = _segmented_journal(tmp_path)
    source = manifest_path(state).read_bytes()
    child = """
import sys
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.journal_retention import prune_before_checkpoint
prune_before_checkpoint(PeerJournal(sys.argv[1]))
"""
    # strace delivers a real fatal signal before the second quarantine rename;
    # it does not replace a syscall result or any production function.
    crashed = subprocess.run(  # nosec B603
        [
            "strace",
            "-qq",
            "-e",
            "trace=rename",
            "-e",
            "inject=rename:signal=SIGKILL:when=2",
            sys.executable,
            "-c",
            child,
            str(state),
        ],
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert crashed.returncode in (-signal.SIGKILL, 128 + signal.SIGKILL), crashed.stderr
    assert "SIGKILL" in crashed.stderr
    assert manifest_path(state).read_bytes() == source
    peer_segments = segment_dir(state)
    assert prune_plan_path(peer_segments).is_file()
    assert list(prune_quarantine_path(peer_segments).iterdir())
    return state, journal, checkpoint


def _write_source_only_plan(
    state: Path, journal: PeerJournal, checkpoint: JournalCheckpoint
) -> tuple[Path, PrunePlan]:
    peer_segments = segment_dir(state)
    current = journal.segment_state("hub-b")
    target, removed = current.manifest.prune_through(checkpoint.peers["hub-b"].sealed_chain_sha256)
    plan = PrunePlan.create(
        peer_id="hub-b",
        source_manifest=manifest_path(state).read_bytes(),
        target_manifest=target.to_bytes(),
        filenames=tuple(record.filename for record in removed),
    )
    write_prune_plan(peer_segments, plan)
    return peer_segments, plan


def test_prune_requires_a_verified_checkpoint(tmp_path: Path) -> None:
    journal = PeerJournal(
        tmp_path / "state",
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=1),
    )
    journal.append_events("hub-b", [_event(1)])

    with pytest.raises(JournalIntegrityError, match="requires a verified checkpoint"):
        prune_before_checkpoint(journal)


def test_prune_removes_only_checkpoint_prefix_and_append_uses_compact_base(tmp_path: Path) -> None:
    state, journal, checkpoint = _segmented_journal(tmp_path)
    journal.append_events("hub-b", [_event(3)])
    before = segment_paths(state)
    removed_bytes = sum(path.stat().st_size for path in before[:2])
    assert len(before) == 3

    report = prune_before_checkpoint(journal)[0]

    assert report.to_dict() == {
        "peer_id": "hub-b",
        "checkpoint_cursor": 2,
        "segments_removed": 2,
        "segment_bytes_removed": removed_bytes,
        "base_last_seq": 2,
        "remaining_segments": 1,
        "changed": True,
    }
    assert "removed_segments=2" in report.render()
    assert segment_paths(state) == before[2:]
    assert [event.seq for event in journal.read_events("hub-b")] == [3]
    assert journal.verified_checkpoint() == checkpoint
    assert journal.append_events("hub-b", [_event(4)]) == 4
    assert [event.seq for event in journal.replay_plan().suffixes["hub-b"]] == [3, 4]

    unchanged = prune_before_checkpoint(journal, ["hub-b"])[0]
    assert unchanged.changed is False
    assert unchanged.segments_removed == 0


def test_leased_prune_and_crash_recovery_use_the_journal_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, journal, checkpoint = _segmented_journal(tmp_path / "prune")
    with journal.writer_lock("maintenance"):
        report = prune_before_checkpoint(journal)[0]
        assert report.segments_removed == 2
        assert journal.verified_checkpoint() == checkpoint

    state, journal, checkpoint = _segmented_journal(tmp_path / "recovery")
    peer_segments = segment_dir(state)
    real_replace = atomic_replace_bytes_at

    def deny_manifest_creation(
        directory_descriptor: int, filename: str, data: bytes, *, label: str
    ) -> None:
        assert filename == MANIFEST_FILE_NAME
        # Change the real directory at the exact manifest boundary; the real open gets EACCES.
        os.fchmod(directory_descriptor, 0o500)
        return real_replace(directory_descriptor, filename, data, label=label)

    with journal.writer_lock("maintenance"):
        try:
            with monkeypatch.context() as patch:
                patch.setattr(journal_retention, "atomic_replace_bytes_at", deny_manifest_creation)
                with pytest.raises(JournalIntegrityError, match="cannot persist"):
                    prune_before_checkpoint(journal)
        finally:
            peer_segments.chmod(0o700)
    assert prune_plan_path(segment_dir(state)).exists()
    with journal.writer_lock("recovery"):
        assert [entry.seq for entry in journal.read_events("hub-b")] == [1, 2]
        assert journal.verified_checkpoint() == checkpoint
    assert not prune_plan_path(segment_dir(state)).exists()


def test_leased_recovery_reports_real_quarantine_descriptor_exhaustion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name != "posix" or not os.path.isdir("/proc/self/fd"):
        pytest.skip("real descriptor-limit proof requires Linux /proc/self/fd")
    import resource

    state, journal, checkpoint = _segmented_journal(tmp_path)
    peer_segments, _plan = _write_source_only_plan(state, journal, checkpoint)
    quarantine = prune_quarantine_path(peer_segments)
    quarantine.mkdir(mode=0o700)
    real_read = _read_manifest_at
    soft_limit, hard_limit = resource.getrlimit(resource.RLIMIT_NOFILE)

    def exhaust_descriptors_after_manifest(
        directory_descriptor: int, peer_id: str
    ) -> tuple[SegmentManifest, bytes]:
        result = real_read(directory_descriptor, peer_id)
        # The real scandir must duplicate the held directory FD; a real RLIMIT refuses it.
        open_descriptors = len(os.listdir("/proc/self/fd")) - 1
        resource.setrlimit(resource.RLIMIT_NOFILE, (open_descriptors, hard_limit))
        return result

    with journal.writer_lock("recovery"):
        try:
            with monkeypatch.context() as patch:
                patch.setattr(
                    journal_retention, "_read_manifest_at", exhaust_descriptors_after_manifest
                )
                with pytest.raises(JournalIntegrityError, match="quarantine is unreadable"):
                    journal.read_events("hub-b")
        finally:
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft_limit, hard_limit))
    assert prune_plan_path(peer_segments).exists()


def test_leased_recovery_reports_real_quarantine_entry_stat_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, journal, checkpoint = _segmented_journal(tmp_path)
    peer_segments, plan = _write_source_only_plan(state, journal, checkpoint)
    quarantine = prune_quarantine_path(peer_segments)
    quarantine.mkdir(mode=0o700)
    (peer_segments / plan.filenames[0]).rename(quarantine / plan.filenames[0])
    real_exists = journal_retention._regular_file_exists_at

    def deny_entry_search(directory_descriptor: int, filename: str, *, label: str) -> bool:
        # The validated held directory loses search permission before the real stat.
        os.fchmod(directory_descriptor, 0o400)
        try:
            return real_exists(directory_descriptor, filename, label=label)
        finally:
            os.fchmod(directory_descriptor, 0o700)

    with journal.writer_lock("recovery"):
        with monkeypatch.context() as patch:
            patch.setattr(journal_retention, "_regular_file_exists_at", deny_entry_search)
            with pytest.raises(JournalIntegrityError, match="metadata is unreadable"):
                journal.read_events("hub-b")
    assert prune_plan_path(peer_segments).exists()
    assert (quarantine / plan.filenames[0]).is_file()


def test_leased_prune_closes_only_opened_descriptors_after_segment_root_moves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, journal, _checkpoint = _segmented_journal(tmp_path)
    segment_root = state / "journal" / "segments"
    moved = state / "journal" / "segments-held"
    real_read = read_segment_state_at
    changed = False

    def move_after_validated_read(directory_descriptor: int, peer_id: str) -> SegmentState:
        nonlocal changed
        result = real_read(directory_descriptor, peer_id)
        if not changed:
            # Move the real directory after validation so the next real open fails.
            segment_root.rename(moved)
            changed = True
        return result

    with journal.writer_lock("maintenance"):
        try:
            with monkeypatch.context() as patch:
                patch.setattr(journal_retention, "read_segment_state_at", move_after_validated_read)
                with pytest.raises(JournalIntegrityError, match="path is missing"):
                    prune_before_checkpoint(journal)
        finally:
            if changed:
                moved.rename(segment_root)
    assert journal.verified_checkpoint() is not None


def test_leased_recovery_finishes_real_committed_prune_transaction(tmp_path: Path) -> None:
    state, journal, checkpoint = _segmented_journal(tmp_path)
    target, removed = journal.segment_state("hub-b").manifest.prune_through(
        checkpoint.peers["hub-b"].sealed_chain_sha256
    )
    peer_segments, plan = _write_source_only_plan(state, journal, checkpoint)
    quarantine = prune_quarantine_path(peer_segments)
    quarantine.mkdir(mode=0o700)
    for record in removed:
        (peer_segments / record.filename).rename(quarantine / record.filename)
    write_manifest(peer_segments, target)
    assert manifest_path(state).read_bytes() == target.to_bytes()
    assert plan.target_manifest_sha256 != plan.source_manifest_sha256

    with journal.writer_lock("recovery"):
        assert journal.read_events("hub-b") == []
        assert journal.verified_checkpoint() == checkpoint
    assert not prune_plan_path(peer_segments).exists()
    assert not quarantine.exists()


def test_descriptor_recovery_accepts_absent_peer_or_segment_root(tmp_path: Path) -> None:
    state = tmp_path / "state"
    PeerJournal(state)
    root_descriptor = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert journal_retention.recover_prune_at(root_descriptor, "hub-b") is False
        (state / "journal" / "segments").rmdir()
        assert journal_retention.recover_prune_at(root_descriptor, "hub-b") is False
    finally:
        os.close(root_descriptor)


def test_leased_recovery_finishes_partly_cleaned_committed_prune(tmp_path: Path) -> None:
    state, journal, checkpoint = _segmented_journal(tmp_path)
    target, removed = journal.segment_state("hub-b").manifest.prune_through(
        checkpoint.peers["hub-b"].sealed_chain_sha256
    )
    peer_segments, _plan = _write_source_only_plan(state, journal, checkpoint)
    quarantine = prune_quarantine_path(peer_segments)
    quarantine.mkdir(mode=0o700)
    for record in removed:
        (peer_segments / record.filename).rename(quarantine / record.filename)
    write_manifest(peer_segments, target)
    (quarantine / removed[0].filename).unlink()

    with journal.writer_lock("recovery"):
        assert journal.read_events("hub-b") == []
    assert not prune_plan_path(peer_segments).exists()
    assert not quarantine.exists()


def test_leased_recovery_rolls_back_plan_before_quarantine(tmp_path: Path) -> None:
    state, journal, checkpoint = _segmented_journal(tmp_path)
    peer_segments, _plan = _write_source_only_plan(state, journal, checkpoint)
    with journal.writer_lock("recovery"):
        assert [entry.seq for entry in journal.read_events("hub-b")] == [1, 2]
    assert not prune_plan_path(peer_segments).exists()


def test_leased_recovery_refuses_quarantine_above_real_entry_bound(tmp_path: Path) -> None:
    state, journal, checkpoint = _segmented_journal(tmp_path)
    peer_segments, _plan = _write_source_only_plan(state, journal, checkpoint)
    quarantine = prune_quarantine_path(peer_segments)
    quarantine.mkdir(mode=0o700)
    for index in range(MAX_PRUNE_PLAN_FILENAMES + 1):
        (quarantine / f"extra-{index:05d}").touch()

    with journal.writer_lock("recovery"):
        with pytest.raises(JournalIntegrityError, match="exceeds plan bound"):
            journal.read_events("hub-b")
    assert prune_plan_path(peer_segments).exists()


@pytest.mark.parametrize(
    "corruption, message",
    [
        ("orphan", "orphaned"),
        ("wrong-peer", "peer does not match"),
        ("extra", "unplanned entries"),
        ("both", "both locations"),
        ("neither", "neither location"),
        ("non-regular", "not a regular file"),
        ("target-retains", "outside quarantine"),
        ("third-manifest", "neither transaction state"),
    ],
)
def test_leased_recovery_refuses_real_corrupt_transaction(
    tmp_path: Path, corruption: str, message: str
) -> None:
    state, journal, checkpoint = _segmented_journal(tmp_path)
    target, _removed = journal.segment_state("hub-b").manifest.prune_through(
        checkpoint.peers["hub-b"].sealed_chain_sha256
    )
    peer_segments, plan = _write_source_only_plan(state, journal, checkpoint)
    quarantine = prune_quarantine_path(peer_segments)
    if corruption == "orphan":
        prune_plan_path(peer_segments).unlink()
        quarantine.mkdir(mode=0o700)
    elif corruption == "wrong-peer":
        prune_plan_path(peer_segments).unlink()
        write_prune_plan(peer_segments, replace(plan, peer_id="hub-c"))
    elif corruption == "extra":
        quarantine.mkdir(mode=0o700)
        (quarantine / "unexpected").write_text("x", encoding="utf-8")
    elif corruption == "both":
        quarantine.mkdir(mode=0o700)
        held = peer_segments / plan.filenames[0]
        (quarantine / held.name).write_bytes(held.read_bytes())
    elif corruption == "neither":
        (peer_segments / plan.filenames[0]).unlink()
    elif corruption == "non-regular":
        quarantine.mkdir(mode=0o700)
        (quarantine / plan.filenames[0]).mkdir()
    elif corruption == "target-retains":
        write_manifest(peer_segments, target)
    else:
        source, _raw = read_manifest(peer_segments, "hub-b")
        write_manifest(peer_segments, replace(source, next_ordinal=source.next_ordinal + 1))

    with journal.writer_lock("recovery"):
        with pytest.raises(JournalIntegrityError, match=message):
            journal.read_events("hub-b")
    assert prune_plan_path(peer_segments).exists() is (corruption != "orphan")


def test_leased_prune_root_swap_never_mutates_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, journal, _checkpoint = _segmented_journal(tmp_path / "original")
    replacement = tmp_path / "replacement"
    other = PeerJournal(replacement)
    other.append_events("replacement-other", [_event(1)])
    replacement_file = replacement / "journal" / "replacement-other.jsonl"
    before = replacement_file.read_bytes()
    retired = tmp_path / "retired"
    real_replace = atomic_replace_bytes_at

    def swap_before_manifest(
        directory_descriptor: int, filename: str, data: bytes, *, label: str
    ) -> None:
        # A call-through swap fixes the race boundary while retaining the real manifest write.
        if filename == MANIFEST_FILE_NAME:
            state.rename(retired)
            replacement.rename(state)
        return real_replace(directory_descriptor, filename, data, label=label)

    monkeypatch.setattr(journal_retention, "atomic_replace_bytes_at", swap_before_manifest)
    with journal.writer_lock("prune"):
        with pytest.raises(StateRootDetached, match="detached"):
            prune_before_checkpoint(journal)

    assert (state / "journal" / "replacement-other.jsonl").read_bytes() == before
    assert not prune_plan_path(segment_dir(state)).exists()


@pytest.mark.parametrize("leased", [False, True])
def test_prune_batches_a_large_checkpoint_prefix(tmp_path: Path, leased: bool) -> None:
    state = tmp_path / "state"
    journal = PeerJournal(state)
    peer_segments = segment_dir(state)
    peer_segments.mkdir(parents=True, mode=0o700)
    peer_segments.parent.chmod(0o700)
    records: list[SegmentRecord] = []
    previous: str | None = None
    count = MAX_PRUNE_PLAN_FILENAMES + 1
    for seq in range(1, count + 1):
        data, _last = encode_event_batch("hub-b", [_event(seq)], after_seq=seq - 1)
        record = SegmentRecord.create(
            ordinal=seq,
            first_seq=seq,
            last_seq=seq,
            event_count=1,
            data=data,
            previous_chain_sha256=previous,
        )
        destination = peer_segments / record.filename
        destination.write_bytes(data)
        destination.chmod(0o400)
        records.append(record)
        previous = record.chain_sha256
    write_manifest(
        peer_segments,
        SegmentManifest(peer_id="hub-b", next_ordinal=count + 1, segments=tuple(records)),
    )
    replace_cursor(state / "cursor" / "hub-b.cursor", "hub-b", count)
    assert [event.seq for event in journal.read_events("hub-b")] == list(range(1, count + 1))
    checkpoint = journal.create_checkpoint(clock=lambda: 10000.0)
    assert len(segment_paths(state)) == count
    if leased:
        with journal.writer_lock("maintenance"):
            report = prune_before_checkpoint(journal)[0]
    else:
        report = prune_before_checkpoint(journal)[0]
    assert report.segments_removed == count
    assert report.base_last_seq == checkpoint.peers["hub-b"].sealed_last_seq == count
    assert segment_paths(state) == []
    assert journal.verified_checkpoint() == checkpoint
    assert not prune_plan_path(peer_segments).exists()
    assert not prune_quarantine_path(peer_segments).exists()
    restarted = PeerJournal(state)
    assert restarted.verified_checkpoint() == checkpoint
    assert restarted.append_events("hub-b", [_event(count + 1)]) == count + 1
    assert [event.seq for event in restarted.read_events("hub-b")] == [count + 1]


def test_prune_preserves_forward_compatible_events_in_the_checkpoint(tmp_path: Path) -> None:
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1_000_000, segment_max_events=1),
    )
    opaque = StoredEvent(1, 1001.0, "mailbox_watermark_v_next", {"through_seq": 7})
    journal.append_events("hub-b", [opaque])
    journal.append_events("hub-b", [_event(2)])

    checkpoint = journal.create_checkpoint(clock=lambda: 2000.0)
    report = prune_before_checkpoint(journal)[0]
    restarted = PeerJournal(state).replay_plan()

    assert report.segments_removed == 2
    assert segment_paths(state) == []
    assert restarted.checkpoint == checkpoint
    assert restarted.suffixes["hub-b"] == ()
    retained = [event for event in checkpoint.anchors if event.kind == "mailbox_watermark_v_next"]
    assert len(retained) == 1
    assert retained[0].seq == opaque.seq
    assert retained[0].payload == opaque.payload


def test_prune_refuses_corrupt_checkpoint_and_uncovered_peer(tmp_path: Path) -> None:
    state, journal, _checkpoint = _segmented_journal(tmp_path)
    with pytest.raises(JournalIntegrityError, match="not covered"):
        prune_before_checkpoint(journal, ["hub-c"])

    document = json.loads(checkpoint_path(state).read_bytes())
    document["checkpoint"]["created_at"] = 3000.0
    checkpoint_path(state).write_text(json.dumps(document))
    with pytest.raises(JournalIntegrityError, match="checksum"):
        prune_before_checkpoint(journal)


def test_sigkill_during_prune_rolls_quarantined_segments_back(tmp_path: Path) -> None:
    state, journal, checkpoint = _leave_source_transaction(tmp_path)
    peer_segments = segment_dir(state)
    assert recover_prune(peer_segments, "hub-b") is True
    assert len(segment_paths(state)) == 2
    assert [event.seq for event in journal.read_events("hub-b")] == [1, 2]
    assert journal.verified_checkpoint() == checkpoint
    assert not prune_plan_path(peer_segments).exists()
    assert not prune_quarantine_path(peer_segments).exists()


def test_target_manifest_failure_finishes_quarantine_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, journal, checkpoint = _segmented_journal(tmp_path)
    original_unlink = durable_unlink

    def fail_first_segment(path: Path, *, label: str, missing_ok: bool = False) -> None:
        if label.startswith("pruned segment"):
            raise JournalIntegrityError("injected unlink refusal")
        return original_unlink(path, label=label, missing_ok=missing_ok)

    monkeypatch.setattr(journal_retention, "durable_unlink", fail_first_segment)
    with pytest.raises(JournalIntegrityError, match="injected unlink refusal"):
        prune_before_checkpoint(journal)

    peer_segments = segment_dir(state)
    assert prune_plan_path(peer_segments).exists()
    monkeypatch.setattr(journal_retention, "durable_unlink", original_unlink)
    assert recover_prune(peer_segments, "hub-b") is True
    assert segment_paths(state) == []
    assert journal.verified_checkpoint() == checkpoint
    assert journal.append_events("hub-b", [_event(3)]) == 3


def test_target_manifest_recovery_resumes_after_partial_quarantine_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, journal, checkpoint = _segmented_journal(tmp_path)
    original_unlink = durable_unlink
    removed = 0

    def fail_second_segment(path: Path, *, label: str, missing_ok: bool = False) -> None:
        nonlocal removed
        if label.startswith("pruned segment"):
            removed += 1
            if removed == 2:
                raise JournalIntegrityError("injected second unlink refusal")
        return original_unlink(path, label=label, missing_ok=missing_ok)

    with monkeypatch.context() as patch:
        patch.setattr(journal_retention, "durable_unlink", fail_second_segment)
        with pytest.raises(JournalIntegrityError, match="injected second unlink refusal"):
            prune_before_checkpoint(journal)

    peer_segments = segment_dir(state)
    assert len(list(prune_quarantine_path(peer_segments).iterdir())) == 1
    assert recover_prune(peer_segments, "hub-b") is True
    assert segment_paths(state) == []
    assert journal.verified_checkpoint() == checkpoint


def test_orphaned_quarantine_fails_closed(tmp_path: Path) -> None:
    state = tmp_path / "state"
    journal = PeerJournal(state)
    peer_segments = segment_dir(state)
    peer_segments.mkdir(parents=True, mode=0o700)
    peer_segments.chmod(0o700)
    quarantine = prune_quarantine_path(peer_segments)
    quarantine.mkdir(mode=0o700)

    with pytest.raises(JournalIntegrityError, match="orphaned"):
        journal.segment_state("hub-b")


def test_retention_wraps_filesystem_metadata_and_listing_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "entry"
    path.write_text("x", encoding="utf-8")

    def fail_lstat(_path: Path) -> NoReturn:
        raise PermissionError("denied")

    with monkeypatch.context() as patch:
        patch.setattr(type(path), "lstat", fail_lstat)
        with pytest.raises(JournalIntegrityError, match="metadata is unreadable"):
            journal_retention._regular_file_exists(path, label="test entry")

    state, journal, checkpoint = _segmented_journal(tmp_path / "quarantine")
    peer_segments, _plan = _write_source_only_plan(state, journal, checkpoint)
    quarantine = prune_quarantine_path(peer_segments)
    quarantine.mkdir(mode=0o700)

    original_lstat = type(quarantine).lstat
    with monkeypatch.context() as patch:

        def fail_quarantine_lstat(candidate: Path) -> os.stat_result:
            if candidate == quarantine:
                raise PermissionError("denied")
            return original_lstat(candidate)

        patch.setattr(type(quarantine), "lstat", fail_quarantine_lstat)
        with pytest.raises(JournalIntegrityError, match="quarantine is unreadable"):
            recover_prune(peer_segments, "hub-b")

    original_iterdir = type(quarantine).iterdir
    with monkeypatch.context() as patch:

        def fail_quarantine_iterdir(candidate: Path) -> Iterator[Path]:
            if candidate == quarantine:
                raise PermissionError("denied")
            return original_iterdir(candidate)

        patch.setattr(type(quarantine), "iterdir", fail_quarantine_iterdir)
        with pytest.raises(JournalIntegrityError, match="quarantine is unreadable"):
            recover_prune(peer_segments, "hub-b")


def test_orphaned_quarantine_metadata_failure_is_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "state"
    PeerJournal(state)
    peer_segments = segment_dir(state)
    peer_segments.mkdir(parents=True, mode=0o700)
    peer_segments.chmod(0o700)
    quarantine = prune_quarantine_path(peer_segments)
    original_lstat = type(quarantine).lstat

    def fail_quarantine_lstat(candidate: Path) -> os.stat_result:
        if candidate == quarantine:
            raise PermissionError("denied")
        return original_lstat(candidate)

    monkeypatch.setattr(type(quarantine), "lstat", fail_quarantine_lstat)
    with pytest.raises(JournalIntegrityError, match="quarantine is unreadable"):
        recover_prune(peer_segments, "hub-b")


def test_recovery_rolls_back_a_plan_written_before_quarantine_creation(tmp_path: Path) -> None:
    state, journal, checkpoint = _segmented_journal(tmp_path)
    peer_segments, _plan = _write_source_only_plan(state, journal, checkpoint)

    assert recover_prune(peer_segments, "hub-b") is True
    assert len(segment_paths(state)) == 2
    assert journal.verified_checkpoint() == checkpoint


@pytest.mark.parametrize(
    ("fault", "match"),
    [
        ("wrong-peer", "peer does not match"),
        ("both", "both locations"),
        ("neither", "neither location"),
        ("mode", "mode must be 0700"),
        ("not-directory", "not a directory"),
        ("extra", "unplanned entries"),
        ("non-regular", "not a regular file"),
    ],
)
def test_source_transaction_corruption_fails_closed(tmp_path: Path, fault: str, match: str) -> None:
    state, _journal, _checkpoint = _leave_source_transaction(tmp_path)
    peer_segments = segment_dir(state)
    quarantine = prune_quarantine_path(peer_segments)
    held = next(quarantine.iterdir())
    peer_id = "hub-c" if fault == "wrong-peer" else "hub-b"
    if fault == "both":
        retained = peer_segments / held.name
        retained.write_bytes(held.read_bytes())
        retained.chmod(0o400)
    elif fault == "neither":
        held.unlink()
    elif fault == "mode":
        quarantine.chmod(0o755)
    elif fault == "not-directory":
        for entry in quarantine.iterdir():
            entry.unlink()
        quarantine.rmdir()
        quarantine.write_text("not a directory")
    elif fault == "extra":
        (quarantine / "unexpected").write_text("x")
    elif fault == "non-regular":
        held.unlink()
        held.mkdir()

    with pytest.raises(JournalIntegrityError, match=match):
        recover_prune(peer_segments, peer_id)


def test_target_transaction_refuses_a_removed_file_outside_quarantine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, journal, _checkpoint = _segmented_journal(tmp_path)
    original_unlink = durable_unlink

    def fail_first_segment(path: Path, *, label: str, missing_ok: bool = False) -> None:
        if label.startswith("pruned segment"):
            raise JournalIntegrityError("injected unlink refusal")
        return original_unlink(path, label=label, missing_ok=missing_ok)

    with monkeypatch.context() as patch:
        patch.setattr(journal_retention, "durable_unlink", fail_first_segment)
        with pytest.raises(JournalIntegrityError, match="injected unlink refusal"):
            prune_before_checkpoint(journal)
    peer_segments = segment_dir(state)
    held = next(prune_quarantine_path(peer_segments).iterdir())
    retained = peer_segments / held.name
    retained.write_bytes(held.read_bytes())
    retained.chmod(0o400)

    with pytest.raises(JournalIntegrityError, match="still retains"):
        recover_prune(peer_segments, "hub-b")


def test_recovery_refuses_manifest_outside_source_and_target_states(tmp_path: Path) -> None:
    state, _journal, _checkpoint = _leave_source_transaction(tmp_path)
    peer_segments = segment_dir(state)
    source, _raw = read_manifest(peer_segments, "hub-b")
    third = SegmentManifest(
        peer_id=source.peer_id,
        base_last_seq=source.base_last_seq,
        base_chain_sha256=source.base_chain_sha256,
        next_ordinal=source.next_ordinal + 1,
        segments=source.segments,
    )
    write_manifest(peer_segments, third)

    with pytest.raises(JournalIntegrityError, match="neither transaction state"):
        recover_prune(peer_segments, "hub-b")


def test_prune_rejects_duplicate_selection_and_changed_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, journal, _checkpoint = _segmented_journal(tmp_path)
    with pytest.raises(JournalIntegrityError, match="selection contains duplicates"):
        prune_before_checkpoint(journal, ["hub-b", "hub-b"])

    source, _raw = read_manifest(segment_dir(state), "hub-b")
    monkeypatch.setattr(journal_retention, "read_manifest", lambda *_args: (source, b""))
    with pytest.raises(JournalIntegrityError, match="source changed"):
        prune_before_checkpoint(journal)


def test_prune_verifies_the_committed_manifest_postcondition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, journal, _checkpoint = _segmented_journal(tmp_path)
    original_read = read_segment_state
    calls = 0

    def wrong_second_read(active_path: Path, segment_dir: Path, peer_id: str) -> SegmentState:
        nonlocal calls
        calls += 1
        result = original_read(active_path, segment_dir, peer_id)
        if calls == 2:
            return replace(result, manifest=SegmentManifest(peer_id="hub-b"))
        return result

    monkeypatch.setattr(journal_retention, "read_segment_state", wrong_second_read)
    with pytest.raises(JournalIntegrityError, match="postcondition failed"):
        prune_before_checkpoint(journal)
