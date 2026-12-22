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
import re
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent

from hang_guard import HANG_GUARD_SECONDS
from journal_test_support import manifest_path, segment_dir, segment_paths
from synapse_fleet.journal_atomic import durable_rename_at, durable_unlink_at
from synapse_fleet.journal_checkpoint import JournalCheckpoint, checkpoint_path
from synapse_fleet.journal_codec import JournalIntegrityError, encode_event_batch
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
    read_manifest,
    write_manifest,
)
from synapse_fleet.journal_storage import replace_cursor
from synapse_fleet.peer_journal import PeerJournal

#: Durable rename-and-unlink pairs timed before a crashing multibatch prune child starts.
_DURABLE_PROBE_PAIRS = 32
#: Headroom of the multibatch child's timeout over its measured durable work.
_DURABLE_WORK_HEADROOM = 3.0
#: The multibatch child's timeout on a disk whose durable operations are fast.
_MULTIBATCH_CHILD_FLOOR_SECONDS = 60.0


def _multibatch_child_timeout(
    directory: Path, clock: Callable[[], float] = time.monotonic
) -> float:
    """Return a timeout that follows this disk's measured cost of the child's durable work.

    Batch 1 moves ``MAX_PRUNE_PLAN_FILENAMES`` segments into quarantine and unlinks them,
    one directory-synced rename and one directory-synced unlink each, before the child is
    killed. That work takes about a minute on a slow shared disk, so a fixed 60 s timeout
    stopped healthy children there. The timeout only has to stop a hung child, so it is
    the measured cost of those pairs with headroom, never less than the fixed floor.
    """
    probe = directory / "durable-probe"
    held = probe / "held"
    held.mkdir(mode=0o700, parents=True)
    probe.chmod(0o700)
    source = os.open(probe, os.O_RDONLY | os.O_DIRECTORY)
    target = os.open(held, os.O_RDONLY | os.O_DIRECTORY)
    try:
        started = clock()
        for index in range(_DURABLE_PROBE_PAIRS):
            name = f"pair-{index}"
            (probe / name).write_bytes(b"x")
            durable_rename_at(source, name, target, name, label=f"probe {name!r}")
            durable_unlink_at(target, name, label=f"probe {name!r}")
        per_pair = (clock() - started) / _DURABLE_PROBE_PAIRS
    finally:
        os.close(source)
        os.close(target)
    measured = _DURABLE_WORK_HEADROOM * per_pair * MAX_PRUNE_PLAN_FILENAMES
    return max(_MULTIBATCH_CHILD_FLOOR_SECONDS, measured)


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
    """Interrupt real source-state pruning after its first quarantined segment."""
    state, journal, checkpoint = _segmented_journal(tmp_path)
    source = manifest_path(state).read_bytes()
    child = """
import sys
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.journal_retention import prune_before_checkpoint
prune_before_checkpoint(PeerJournal(sys.argv[1]))
"""
    # The plan commit precedes both quarantine renames on verified descriptors.
    # Kill before the second quarantine move, without replacing a syscall result.
    process = subprocess.Popen(
        [
            "strace",
            "-qq",
            "-e",
            "trace=renameat",
            "-e",
            "inject=renameat:signal=SIGKILL:when=3",
            sys.executable,
            "-c",
            child,
            str(state),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        _stdout, stderr = process.communicate(timeout=HANG_GUARD_SECONDS)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate(timeout=HANG_GUARD_SECONDS)
    assert process.returncode in (-signal.SIGKILL, 128 + signal.SIGKILL), stderr
    assert "SIGKILL" in stderr
    assert manifest_path(state).read_bytes() == source
    peer_segments = segment_dir(state)
    assert prune_plan_path(peer_segments).is_file()
    assert list(prune_quarantine_path(peer_segments).iterdir())
    return state, journal, checkpoint


def _leave_target_transaction(
    tmp_path: Path, *, removed_segments: int, leased: bool = False
) -> tuple[Path, PeerJournal, JournalCheckpoint]:
    """Kill a real prune during quarantine deletion after its manifest commit."""
    state, journal, checkpoint = _segmented_journal(tmp_path)
    target, records = journal.segment_state("hub-b").manifest.prune_through(
        checkpoint.peers["hub-b"].sealed_chain_sha256
    )
    child = """
import sys
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.journal_retention import prune_before_checkpoint

journal = PeerJournal(sys.argv[1])
if sys.argv[2] == "leased":
    with journal.writer_lock("crashing-maintenance"):
        prune_before_checkpoint(journal)
else:
    prune_before_checkpoint(journal)
"""
    syscall = "unlinkat"
    process = subprocess.Popen(
        [
            "strace",
            "-qq",
            "-e",
            f"trace={syscall}",
            "-e",
            f"inject={syscall}:signal=SIGKILL:when={removed_segments + 1}",
            sys.executable,
            "-c",
            child,
            str(state),
            "leased" if leased else "unleased",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        _stdout, stderr = process.communicate(timeout=HANG_GUARD_SECONDS)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate(timeout=HANG_GUARD_SECONDS)
    assert process.returncode in (-signal.SIGKILL, 128 + signal.SIGKILL), stderr
    assert "SIGKILL" in stderr
    assert manifest_path(state).read_bytes() == target.to_bytes()
    peer_segments = segment_dir(state)
    assert prune_plan_path(peer_segments).is_file()
    remaining = list(prune_quarantine_path(peer_segments).iterdir())
    assert len(remaining) == len(records) - removed_segments
    assert segment_paths(state) == []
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


def _recover_after_native_descriptor_close(
    tmp_path: Path,
    state: Path,
    *,
    boundary: Path,
    leased: bool,
    expected: str,
    mutate: Callable[[int], None],
) -> None:
    """Apply a real external constraint while one traced recovery close is delayed."""
    trace = tmp_path / "recovery.trace"
    pid_path = tmp_path / "recovery.pid"
    child = """
import os
import resource
import sys
from pathlib import Path
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_retention import recover_prune

journal = PeerJournal(sys.argv[1])
original_limits = resource.getrlimit(resource.RLIMIT_NOFILE)
Path(sys.argv[2]).write_text(str(os.getpid()))
try:
    if sys.argv[3] == "leased":
        with journal.writer_lock("constrained-recovery"):
            journal.read_events("hub-b")
    else:
        recover_prune(Path(sys.argv[1]) / "journal/segments/hub-b", "hub-b")
except JournalIntegrityError as exc:
    assert sys.argv[4] in str(exc), str(exc)
    print(exc)
else:
    raise AssertionError("constrained recovery unexpectedly succeeded")
finally:
    resource.setrlimit(resource.RLIMIT_NOFILE, original_limits)
"""
    process = subprocess.Popen(
        [
            "strace",
            "-qq",
            "-yy",
            "-o",
            str(trace),
            "-P",
            str(boundary),
            "-e",
            "trace=read,getdents64,fstat,close",
            "-e",
            "inject=close:delay_exit=3s:when=1",
            sys.executable,
            "-c",
            child,
            str(state),
            str(pid_path),
            "leased" if leased else "unleased",
            expected,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while True:
            observed = trace.read_text() if trace.is_file() else ""
            if pid_path.is_file() and "read(" in observed:
                break
            assert process.poll() is None, "recovery exited before the selected descriptor read"
            assert time.monotonic() < deadline, "selected descriptor read was not observed"
            time.sleep(0.005)
        producer_pid = int(pid_path.read_text())
        assert os.getpgid(producer_pid) == process.pid
        descriptors = Path(f"/proc/{producer_pid}/fd")
        while True:
            held: list[str] = []
            for path in descriptors.iterdir():
                try:
                    held.append(os.readlink(path))
                except FileNotFoundError:
                    continue
            if str(boundary) not in held:
                break
            assert process.poll() is None
            assert time.monotonic() < deadline, "selected descriptor remained open"
            time.sleep(0.005)
        mutate(producer_pid)
        stdout, stderr = process.communicate(timeout=HANG_GUARD_SECONDS)
        assert process.returncode == 0, stderr
        assert not stderr, stderr
        assert expected in stdout
        assert "DELAYED" in trace.read_text()
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate(timeout=HANG_GUARD_SECONDS)


def test_prune_requires_a_verified_checkpoint(tmp_path: Path) -> None:
    """Refuse segment deletion until a verified checkpoint covers the retained history."""
    journal = PeerJournal(
        tmp_path / "state",
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=1),
    )
    journal.append_events("hub-b", [_event(1)])

    with pytest.raises(JournalIntegrityError, match="requires a verified checkpoint"):
        prune_before_checkpoint(journal)


def test_prune_removes_only_checkpoint_prefix_and_append_uses_compact_base(tmp_path: Path) -> None:
    """Prune only covered segments and preserve suffix replay and subsequent appends."""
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


def test_leased_prune_and_crash_recovery_use_the_journal_root(tmp_path: Path) -> None:
    """A real manifest creation refusal retains recoverable quarantined segments."""
    state, journal, checkpoint = _segmented_journal(tmp_path / "prune")
    with journal.writer_lock("maintenance"):
        report = prune_before_checkpoint(journal)[0]
        assert report.segments_removed == 2
        assert journal.verified_checkpoint() == checkpoint

    state, journal, checkpoint = _segmented_journal(tmp_path / "recovery")
    peer_segments = segment_dir(state)
    source = manifest_path(state).read_bytes()
    segment_bytes = {path.name: path.read_bytes() for path in segment_paths(state)}
    quarantine = prune_quarantine_path(peer_segments)
    child = """
import sys
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_retention import prune_before_checkpoint

journal = PeerJournal(sys.argv[1])
with journal.writer_lock("maintenance"):
    try:
        prune_before_checkpoint(journal)
    except JournalIntegrityError as exc:
        assert "cannot persist" in str(exc), str(exc)
        assert "Permission denied" not in str(exc), str(exc)
        print(exc)
    else:
        raise AssertionError("manifest creation unexpectedly succeeded")
"""
    trace = tmp_path / "manifest-refusal.trace"
    process = subprocess.Popen(
        [
            "strace",
            "-qq",
            "-yy",
            "-o",
            str(trace),
            "-e",
            "trace=renameat,openat",
            "-e",
            "inject=renameat:delay_exit=3s:when=3",
            sys.executable,
            "-c",
            child,
            str(state),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while not quarantine.is_dir() or len(list(quarantine.iterdir())) != len(segment_bytes):
            assert process.poll() is None, "prune exited before quarantine was complete"
            assert time.monotonic() < deadline, "prune did not quarantine the segments"
            time.sleep(0.005)
        assert manifest_path(state).read_bytes() == source
        peer_segments.chmod(0o500)
        stdout, stderr = process.communicate(timeout=HANG_GUARD_SECONDS)
        assert process.returncode == 0, stderr
        assert not stderr, stderr
        assert "cannot persist segment manifest" in stdout
        assert "Permission denied" not in stdout
        assert "DELAYED" in trace.read_text()
    finally:
        peer_segments.chmod(0o700)
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate(timeout=HANG_GUARD_SECONDS)
    assert manifest_path(state).read_bytes() == source
    assert prune_plan_path(peer_segments).is_file()
    assert {path.name: path.read_bytes() for path in quarantine.iterdir()} == segment_bytes
    with journal.writer_lock("recovery"):
        assert [entry.seq for entry in journal.read_events("hub-b")] == [1, 2]
        assert journal.verified_checkpoint() == checkpoint
    assert not prune_plan_path(segment_dir(state)).exists()
    assert not quarantine.exists()
    assert {path.name: path.read_bytes() for path in segment_paths(state)} == segment_bytes


def _exhaust_native_descriptor_limit(producer_pid: int) -> None:
    """Limit only the traced producer below its first available descriptor."""
    import resource

    held = {int(path.name) for path in Path(f"/proc/{producer_pid}/fd").iterdir()}
    first_free = next(index for index in range(max(held) + 2) if index not in held)
    _soft, hard = resource.prlimit(producer_pid, resource.RLIMIT_NOFILE)
    resource.prlimit(producer_pid, resource.RLIMIT_NOFILE, (first_free, hard))


def test_leased_recovery_reports_real_quarantine_descriptor_exhaustion(tmp_path: Path) -> None:
    """A native per-process FD limit refuses the production quarantine iterator."""
    if os.name != "posix" or not os.path.isdir("/proc/self/fd"):
        pytest.skip("real descriptor-limit proof requires Linux /proc/self/fd")
    state, journal, checkpoint = _segmented_journal(tmp_path)
    peer_segments, _plan = _write_source_only_plan(state, journal, checkpoint)
    quarantine = prune_quarantine_path(peer_segments)
    quarantine.mkdir(mode=0o700)
    plan_bytes = prune_plan_path(peer_segments).read_bytes()
    _recover_after_native_descriptor_close(
        tmp_path,
        state,
        boundary=manifest_path(state),
        leased=True,
        expected="quarantine is unreadable",
        mutate=_exhaust_native_descriptor_limit,
    )
    assert prune_plan_path(peer_segments).read_bytes() == plan_bytes
    with journal.writer_lock("permitted-recovery"):
        assert [event.seq for event in journal.read_events("hub-b")] == [1, 2]
        assert journal.verified_checkpoint() == checkpoint
    assert not quarantine.exists()
    assert not prune_plan_path(peer_segments).exists()


def test_leased_recovery_reports_real_quarantine_entry_stat_refusal(tmp_path: Path) -> None:
    """Native search-permission loss refuses stat beneath the held quarantine FD."""
    state, journal, checkpoint = _segmented_journal(tmp_path)
    peer_segments, plan = _write_source_only_plan(state, journal, checkpoint)
    quarantine = prune_quarantine_path(peer_segments)
    quarantine.mkdir(mode=0o700)
    (peer_segments / plan.filenames[0]).rename(quarantine / plan.filenames[0])
    plan_bytes = prune_plan_path(peer_segments).read_bytes()
    quarantined_bytes = (quarantine / plan.filenames[0]).read_bytes()
    try:
        _recover_after_native_descriptor_close(
            tmp_path,
            state,
            boundary=manifest_path(state),
            leased=True,
            expected="metadata is unreadable",
            mutate=lambda _pid: quarantine.chmod(0o400),
        )
    finally:
        quarantine.chmod(0o700)
    assert prune_plan_path(peer_segments).exists()
    assert prune_plan_path(peer_segments).read_bytes() == plan_bytes
    assert (quarantine / plan.filenames[0]).read_bytes() == quarantined_bytes
    with journal.writer_lock("permitted-recovery"):
        assert [event.seq for event in journal.read_events("hub-b")] == [1, 2]
        assert journal.verified_checkpoint() == checkpoint
    assert not quarantine.exists()
    assert not prune_plan_path(peer_segments).exists()


def test_leased_prune_closes_only_opened_descriptors_after_segment_root_moves(
    tmp_path: Path,
) -> None:
    """A native directory move refuses the next prune open without leaking held FDs."""
    child = """
import os
import sys
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_retention import prune_before_checkpoint

journal = PeerJournal(sys.argv[1])
with journal.writer_lock("maintenance"):
    descriptors_before = len(os.listdir("/proc/self/fd"))
    try:
        prune_before_checkpoint(journal)
    except JournalIntegrityError as exc:
        assert sys.argv[2] and sys.argv[2] in str(exc), str(exc)
        print(exc)
    else:
        assert not sys.argv[2], "missing segment root was accepted"
    assert len(os.listdir("/proc/self/fd")) == descriptors_before
"""
    census_state, _journal, _checkpoint = _segmented_journal(tmp_path / "census")
    census_root = census_state / "journal" / "segments"
    census_trace = tmp_path / "prune-census.trace"
    census = subprocess.Popen(
        [
            "strace",
            "-qq",
            "-yy",
            "-o",
            str(census_trace),
            "-e",
            "trace=openat,close",
            sys.executable,
            "-c",
            child,
            str(census_state),
            "",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        _stdout, stderr = census.communicate(timeout=HANG_GUARD_SECONDS)
    finally:
        if census.poll() is None:
            os.killpg(census.pid, signal.SIGKILL)
        census.communicate(timeout=HANG_GUARD_SECONDS)
    assert census.returncode == 0, stderr
    assert not stderr, stderr
    calls = census_trace.read_text().splitlines()
    plan_open = next(
        index
        for index, line in enumerate(calls)
        if line.startswith("openat(") and '".prune-plan-v1.json.' in line and "O_CREAT" in line
    )
    root_open = re.compile(r"^openat\(.*\)\s+= \d+<" + re.escape(str(census_root)) + r">$")
    roots = [index for index, line in enumerate(calls) if root_open.match(line)]
    transaction_open = max(index for index in roots if index < plan_open)
    parent_open = re.compile(r"^openat\(\d+<" + re.escape(str(census_root.parent)) + r">,")
    selected_opens = [index for index, line in enumerate(calls) if parent_open.match(line)]
    ordinal = selected_opens.index(transaction_open) + 1
    closed_before = sum(
        line.startswith("close(") and f"<{census_root.parent}>" in line and "= 0" in line
        for line in calls[:transaction_open]
    )
    assert ordinal > 1
    assert closed_before > 0

    state, journal, checkpoint = _segmented_journal(tmp_path / "race")
    segment_root = state / "journal" / "segments"
    moved = state / "journal" / "segments-held"
    source = manifest_path(state).read_bytes()
    before = {path.name: path.read_bytes() for path in segment_paths(state)}
    trace = tmp_path / "root-move.trace"
    process = subprocess.Popen(
        [
            "strace",
            "-qq",
            "-yy",
            "-o",
            str(trace),
            "-P",
            str(segment_root.parent),
            "-e",
            "trace=openat,close",
            "-e",
            f"inject=openat:delay_enter=3s:when={ordinal}",
            sys.executable,
            "-c",
            child,
            str(state),
            "path is missing",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while True:
            observed = trace.read_text().splitlines() if trace.is_file() else []
            closed = [
                line
                for line in observed
                if line.startswith("close(")
                and f"<{segment_root.parent}>" in line
                and "= 0" in line
            ]
            if len(closed) == closed_before:
                break
            assert process.poll() is None, "prune exited before its transaction-root open"
            assert len(closed) < closed_before, (
                "transaction-root open finished before directory move"
            )
            assert time.monotonic() < deadline, "prune did not close its validated segment root"
            time.sleep(0.005)
        segment_root.rename(moved)
        stdout, stderr = process.communicate(timeout=HANG_GUARD_SECONDS)
        assert process.returncode == 0, stderr
        assert not stderr, stderr
        assert "path is missing" in stdout
        assert "DELAYED" in trace.read_text()
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate(timeout=HANG_GUARD_SECONDS)
        if moved.exists():
            moved.rename(segment_root)
    assert manifest_path(state).read_bytes() == source
    assert {path.name: path.read_bytes() for path in segment_paths(state)} == before
    assert not prune_plan_path(segment_dir(state)).exists()
    with journal.writer_lock("after-restoration"):
        assert journal.verified_checkpoint() == checkpoint
        assert [event.seq for event in journal.read_events("hub-b")] == [1, 2]
        assert prune_before_checkpoint(journal)[0].segments_removed == 2
        assert journal.append_events("hub-b", [_event(3)]) == 3
        assert [event.seq for event in journal.read_events("hub-b")] == [3]


def test_leased_recovery_finishes_real_committed_prune_transaction(tmp_path: Path) -> None:
    """Finish cleanup when the committed manifest already excludes quarantined segments."""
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
    """The public leased reader admits empty state with either segment layout absent."""
    state = tmp_path / "state"
    journal = PeerJournal(state)
    with journal.writer_lock("empty-state-reader"):
        assert journal.read_events("hub-b") == []
        (state / "journal" / "segments").rmdir()
        assert journal.read_events("hub-b") == []
        assert journal.append_events("hub-b", [_event(1)]) == 1
        assert [event.seq for event in journal.read_events("hub-b")] == [1]


def test_leased_recovery_finishes_partly_cleaned_committed_prune(tmp_path: Path) -> None:
    """Resume committed cleanup after an earlier worker removed only some held segments."""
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
    """Recover the source history from an intent written before quarantine creation."""
    state, journal, checkpoint = _segmented_journal(tmp_path)
    peer_segments, _plan = _write_source_only_plan(state, journal, checkpoint)
    with journal.writer_lock("recovery"):
        assert [entry.seq for entry in journal.read_events("hub-b")] == [1, 2]
    assert not prune_plan_path(peer_segments).exists()


@pytest.mark.parametrize("leased", [False, True], ids=["standalone", "leased"])
def test_recovery_refuses_quarantine_above_real_entry_bound(tmp_path: Path, leased: bool) -> None:
    """Refuse an oversized quarantine while retaining its transaction evidence."""
    state, journal, checkpoint = _segmented_journal(tmp_path)
    peer_segments, _plan = _write_source_only_plan(state, journal, checkpoint)
    quarantine = prune_quarantine_path(peer_segments)
    quarantine.mkdir(mode=0o700)
    for index in range(MAX_PRUNE_PLAN_FILENAMES + 1):
        (quarantine / f"extra-{index:05d}").touch()

    plan_bytes = prune_plan_path(peer_segments).read_bytes()
    segments = {path.name: path.read_bytes() for path in segment_paths(state)}
    with pytest.raises(JournalIntegrityError, match="exceeds plan bound"):
        if leased:
            with journal.writer_lock("recovery"):
                journal.read_events("hub-b")
        else:
            recover_prune(peer_segments, "hub-b")
    assert prune_plan_path(peer_segments).read_bytes() == plan_bytes
    assert {path.name: path.read_bytes() for path in segment_paths(state)} == segments
    assert sum(1 for _ in quarantine.iterdir()) == MAX_PRUNE_PLAN_FILENAMES + 1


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
    """Reject inconsistent prune transactions without silently consuming their evidence."""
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


def test_leased_prune_root_swap_never_mutates_replacement(tmp_path: Path) -> None:
    """An independent root replacement cannot redirect a leased manifest write."""
    state, journal, _checkpoint = _segmented_journal(tmp_path / "original")
    replacement = tmp_path / "replacement"
    other = PeerJournal(replacement)
    other.append_events("replacement-other", [_event(1)])
    replacement_file = replacement / "journal" / "replacement-other.jsonl"
    before = replacement_file.read_bytes()
    replacement_bytes = {
        path.relative_to(replacement): path.read_bytes()
        for path in replacement.rglob("*")
        if path.is_file()
    }
    retired = tmp_path / "retired"
    quarantine = prune_quarantine_path(segment_dir(state))
    source = manifest_path(state).read_bytes()
    child = """
import sys
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.journal_lock import StateRootDetached
from synapse_fleet.journal_retention import prune_before_checkpoint

journal = PeerJournal(sys.argv[1])
with journal.writer_lock("prune"):
    try:
        prune_before_checkpoint(journal)
    except StateRootDetached as exc:
        assert "detached" in str(exc), str(exc)
        print(exc)
    else:
        raise AssertionError("replaced state root was accepted")
"""
    process = subprocess.Popen(
        [
            "strace",
            "-qq",
            "-e",
            "trace=renameat",
            "-e",
            "inject=renameat:delay_exit=3s:when=3",
            sys.executable,
            "-c",
            child,
            str(state),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while not quarantine.is_dir() or len(list(quarantine.iterdir())) != 2:
            assert process.poll() is None, "prune exited before its manifest write"
            assert time.monotonic() < deadline, "prune did not quarantine both segments"
            time.sleep(0.005)
        assert manifest_path(state).read_bytes() == source
        state.rename(retired)
        replacement.rename(state)
        stdout, stderr = process.communicate(timeout=HANG_GUARD_SECONDS)
        assert process.returncode == 0, stderr
        assert "detached" in stdout
        assert "DELAYED" in stderr
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate(timeout=HANG_GUARD_SECONDS)

    assert (state / "journal" / "replacement-other.jsonl").read_bytes() == before
    assert not prune_plan_path(segment_dir(state)).exists()
    assert {
        path.relative_to(state): path.read_bytes() for path in state.rglob("*") if path.is_file()
    } == replacement_bytes
    assert manifest_path(retired).read_bytes() != source
    recovered = PeerJournal(retired)
    with recovered.writer_lock("original-recovery"):
        assert recovered.read_events("hub-b") == []
        assert recovered.verified_checkpoint() is not None
        assert recovered.append_events("hub-b", [_event(3)]) == 3
        assert [event.seq for event in recovered.read_events("hub-b")] == [3]
    assert (state / "journal" / "replacement-other.jsonl").read_bytes() == before


@pytest.mark.parametrize("leased", [False, True])
def test_prune_batches_a_large_checkpoint_prefix(tmp_path: Path, leased: bool) -> None:
    """Prune a prefix larger than one transaction while preserving restart and append state."""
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


@pytest.mark.parametrize(
    ("leased", "crash_point"),
    [
        (False, "between-batches"),
        (True, "after-batch1-manifest"),
        (True, "during-batch2-quarantine"),
    ],
)
def test_sigkill_during_multibatch_prune_recovers_and_resumes(
    tmp_path: Path, leased: bool, crash_point: str
) -> None:
    """Real SIGKILL after batch 1 commits must never brick verify, replay, or resumed prune."""
    from argparse import Namespace

    from synapse_fleet.journal_cli import run_journal_command

    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1_000_000, segment_max_events=1),
    )
    peer_segments = segment_dir(state)
    peer_segments.mkdir(parents=True, mode=0o700)
    peer_segments.parent.chmod(0o700)
    records: list[SegmentRecord] = []
    previous: str | None = None
    count = MAX_PRUNE_PLAN_FILENAMES + 2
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
    checkpoint = journal.create_checkpoint(clock=lambda: 10000.0)
    # Retain one post-checkpoint sealed segment that must survive all prune batches.
    journal.append_events("hub-b", [_event(count + 1)])
    assert len(segment_paths(state)) == count + 1

    child = """
import os
import signal
import sys
from synapse_fleet import journal_retention
from synapse_fleet.peer_journal import PeerJournal

mode = sys.argv[2]
crash_point = sys.argv[3]

if crash_point == "between-batches":
    orig_plan = journal_retention.write_prune_plan
    orig_plan_at = journal_retention.write_prune_plan_at
    calls = 0

    def kill_on_batch2(*args, **kwargs):
        global calls
        calls += 1
        if calls == 2:
            os.kill(os.getpid(), signal.SIGKILL)
        return orig_plan(*args, **kwargs)

    def kill_on_batch2_at(*args, **kwargs):
        global calls
        calls += 1
        if calls == 2:
            os.kill(os.getpid(), signal.SIGKILL)
        return orig_plan_at(*args, **kwargs)

    journal_retention.write_prune_plan = kill_on_batch2
    journal_retention.write_prune_plan_at = kill_on_batch2_at
elif crash_point == "after-batch1-manifest":
    orig_replace = journal_retention.atomic_replace_bytes_at

    def kill_after_manifest(*args, **kwargs):
        result = orig_replace(*args, **kwargs)
        os.kill(os.getpid(), signal.SIGKILL)
        return result

    journal_retention.atomic_replace_bytes_at = kill_after_manifest
else:
    orig_rename_at = journal_retention.durable_rename_at
    renames = 0

    def kill_in_batch2_quarantine(*args, **kwargs):
        global renames
        result = orig_rename_at(*args, **kwargs)
        renames += 1
        if renames == journal_retention.MAX_PRUNE_PLAN_FILENAMES + 1:
            os.kill(os.getpid(), signal.SIGKILL)
        return result

    journal_retention.durable_rename_at = kill_in_batch2_quarantine

journal = PeerJournal(sys.argv[1])
if mode == "leased":
    with journal.writer_lock("crashing-multibatch-prune"):
        journal_retention.prune_before_checkpoint(journal)
else:
    journal_retention.prune_before_checkpoint(journal)
"""
    proc = subprocess.run(
        [sys.executable, "-c", child, str(state), "leased" if leased else "unleased", crash_point],
        capture_output=True,
        text=True,
        timeout=_multibatch_child_timeout(tmp_path),
        check=False,
    )
    assert proc.returncode in (-signal.SIGKILL, 128 + signal.SIGKILL), proc.stderr
    if crash_point in {"after-batch1-manifest", "during-batch2-quarantine"}:
        assert prune_plan_path(peer_segments).is_file()
        assert prune_quarantine_path(peer_segments).is_dir()

    restarted = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1_000_000, segment_max_events=1),
    )
    if leased:
        with restarted.writer_lock("recovery-and-resume"):
            assert restarted.verified_checkpoint() == checkpoint
            mid_state = restarted.segment_state("hub-b")
            assert mid_state.manifest.base_last_seq == MAX_PRUNE_PLAN_FILENAMES
            assert len(mid_state.manifest.segments) == 3
            plan = restarted.replay_plan()
            assert plan.checkpoint == checkpoint
            assert [event.seq for event in plan.suffixes["hub-b"]] == [count + 1]
    else:
        assert restarted.verified_checkpoint() == checkpoint
        mid_state = restarted.segment_state("hub-b")
        assert mid_state.manifest.base_last_seq == MAX_PRUNE_PLAN_FILENAMES
        assert len(mid_state.manifest.segments) == 3
        plan = restarted.replay_plan()
        assert plan.checkpoint == checkpoint
        assert [event.seq for event in plan.suffixes["hub-b"]] == [count + 1]

    # CLI verify succeeds in the intermediate state and reports the 2 remaining prunable segments.
    verify_rc = run_journal_command(
        Namespace(journal_action="verify", state_dir=str(state), peer=None, json=True)
    )
    assert verify_rc == 0

    # Resuming prune removes only the remaining 2 checkpoint-covered segments, keeping count + 1.
    if leased:
        with restarted.writer_lock("resume-prune"):
            resumed = prune_before_checkpoint(restarted)[0]
    else:
        resumed = prune_before_checkpoint(restarted)[0]
    assert resumed.segments_removed == 2
    assert resumed.base_last_seq == count
    assert resumed.remaining_segments == 1
    assert restarted.verified_checkpoint() == checkpoint
    assert [event.seq for event in restarted.read_events("hub-b")] == [count + 1]

    # Creating a fresh checkpoint from an intermediate mid-prune state also succeeds cleanly.
    if crash_point == "between-batches":
        fresh = restarted.create_checkpoint(clock=lambda: 20000.0)
        assert fresh.peers["hub-b"].base_last_seq == count
        assert fresh.peers["hub-b"].event_count == count + 1
        assert restarted.verified_checkpoint() == fresh


def test_checkpoint_creation_succeeds_from_intermediate_multibatch_base(tmp_path: Path) -> None:
    """Creating a new checkpoint while a peer sits at an intermediate batch base succeeds."""
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1_000_000, segment_max_events=1),
    )
    for seq in range(1, 5):
        journal.append_events("hub-b", [_event(seq)])
    first = journal.create_checkpoint(clock=lambda: 2000.0)
    journal.append_events("hub-b", [_event(5)])

    # Simulate completed batch 1 removing segments 1..2 while 3..4 remain covered by `first`.
    peer_segments = segment_dir(state)
    current = journal.segment_state("hub-b").manifest
    intermediate, removed = current.prune_through(current.segments[1].chain_sha256)
    for record in removed:
        (peer_segments / record.filename).unlink()
    write_manifest(peer_segments, intermediate)

    assert journal.verified_checkpoint() == first
    second = journal.create_checkpoint(clock=lambda: 3000.0)
    assert second.peers["hub-b"].base_last_seq == 2
    assert second.peers["hub-b"].base_chain_sha256 == intermediate.base_chain_sha256
    assert second.peers["hub-b"].sealed_last_seq == 5
    assert second.peers["hub-b"].event_count == 5
    assert journal.verified_checkpoint() == second
    report = prune_before_checkpoint(journal)[0]
    assert report.segments_removed == 3
    assert report.base_last_seq == 5
    assert journal.verified_checkpoint() == second


def test_prune_preserves_forward_compatible_events_in_the_checkpoint(tmp_path: Path) -> None:
    """Retain opaque future event payloads in the checkpoint after segment deletion."""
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
    """Reject uncovered peers and checksum-invalid checkpoints before pruning."""
    state, journal, _checkpoint = _segmented_journal(tmp_path)
    with pytest.raises(JournalIntegrityError, match="not covered"):
        prune_before_checkpoint(journal, ["hub-c"])

    document = json.loads(checkpoint_path(state).read_bytes())
    document["checkpoint"]["created_at"] = 3000.0
    checkpoint_path(state).write_text(json.dumps(document))
    with pytest.raises(JournalIntegrityError, match="checksum"):
        prune_before_checkpoint(journal)


def test_sigkill_during_prune_rolls_quarantined_segments_back(tmp_path: Path) -> None:
    """Restore source segments and checkpoint replay after a worker dies during quarantine."""
    state, journal, checkpoint = _leave_source_transaction(tmp_path)
    peer_segments = segment_dir(state)
    assert recover_prune(peer_segments, "hub-b") is True
    assert len(segment_paths(state)) == 2
    assert [event.seq for event in journal.read_events("hub-b")] == [1, 2]
    assert journal.verified_checkpoint() == checkpoint
    assert not prune_plan_path(peer_segments).exists()
    assert not prune_quarantine_path(peer_segments).exists()


@pytest.mark.parametrize("leased", [False, True])
@pytest.mark.parametrize("removed_segments", [0, 1])
def test_sigkill_after_manifest_commit_resumes_quarantine_cleanup(
    tmp_path: Path, leased: bool, removed_segments: int
) -> None:
    """Restart either production prune profile before or after its first unlink."""
    state, journal, checkpoint = _leave_target_transaction(
        tmp_path, removed_segments=removed_segments, leased=leased
    )
    peer_segments = segment_dir(state)
    if leased:
        with journal.writer_lock("recovery"):
            assert journal.read_events("hub-b") == []
            assert journal.verified_checkpoint() == checkpoint
    else:
        assert recover_prune(peer_segments, "hub-b") is True
    assert not prune_plan_path(peer_segments).exists()
    assert not prune_quarantine_path(peer_segments).exists()
    assert segment_paths(state) == []
    assert journal.verified_checkpoint() == checkpoint
    assert journal.append_events("hub-b", [_event(3)]) == 3
    assert [event.seq for event in PeerJournal(state).read_events("hub-b")] == [3]


@pytest.mark.parametrize("leased", [False, True])
def test_committed_prune_preserves_quarantine_on_kernel_unlink_refusal(
    tmp_path: Path, leased: bool
) -> None:
    """An actual kernel policy denial leaves the committed transaction recoverable."""
    state, journal, checkpoint = _leave_target_transaction(
        tmp_path, removed_segments=0, leased=leased
    )
    peer_segments = segment_dir(state)
    quarantine = prune_quarantine_path(peer_segments)
    before = {entry.name: entry.read_bytes() for entry in quarantine.iterdir()}
    plan = prune_plan_path(peer_segments).read_bytes()
    child = """
import ctypes
import errno
import sys
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_retention import recover_prune
from synapse_fleet.peer_journal import PeerJournal

native = ctypes.CDLL("libseccomp.so.2", use_errno=True)
native.seccomp_init.argtypes = [ctypes.c_uint32]
native.seccomp_init.restype = ctypes.c_void_p
native.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
native.seccomp_syscall_resolve_name.restype = ctypes.c_int
native.seccomp_rule_add_array.argtypes = [
    ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p
]
native.seccomp_rule_add_array.restype = ctypes.c_int
native.seccomp_load.argtypes = [ctypes.c_void_p]
native.seccomp_load.restype = ctypes.c_int
native.seccomp_release.argtypes = [ctypes.c_void_p]
context = native.seccomp_init(0x7fff0000)
assert context
try:
    for name in (b"unlink", b"unlinkat"):
        syscall = native.seccomp_syscall_resolve_name(name)
        # aarch64 has no legacy unlink: no process can make that call there,
        # and unlinkat, which it would use instead, stays denied.
        if syscall < 0 and name == b"unlink":
            continue
        assert syscall >= 0
        assert native.seccomp_rule_add_array(
            context, 0x00050000 | errno.EACCES, syscall, 0, None
        ) == 0
    assert native.seccomp_load(context) == 0
    try:
        if sys.argv[2] == "leased":
            journal = PeerJournal(sys.argv[1])
            with journal.writer_lock("denied-recovery"):
                journal.read_events("hub-b")
        else:
            from pathlib import Path
            recover_prune(Path(sys.argv[1]) / "journal/segments/hub-b", "hub-b")
    except JournalIntegrityError as exc:
        assert "cannot remove pruned segment" in str(exc), str(exc)
        assert "Permission denied" not in str(exc), str(exc)
        print(exc)
    else:
        raise AssertionError("kernel-denied unlink succeeded")
finally:
    native.seccomp_release(context)
"""
    denied = subprocess.run(
        [sys.executable, "-c", child, str(state), "leased" if leased else "unleased"],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert denied.returncode == 0, denied.stderr
    assert "cannot remove pruned segment" in denied.stdout
    assert "Permission denied" not in denied.stdout
    assert {entry.name: entry.read_bytes() for entry in quarantine.iterdir()} == before
    assert prune_plan_path(peer_segments).read_bytes() == plan
    with journal.writer_lock("permitted-recovery"):
        assert journal.read_events("hub-b") == []
        assert journal.verified_checkpoint() == checkpoint
    assert not quarantine.exists()
    assert not prune_plan_path(peer_segments).exists()


def test_orphaned_quarantine_fails_closed(tmp_path: Path) -> None:
    """Reject quarantine data lacking a corresponding prune intent."""
    state = tmp_path / "state"
    journal = PeerJournal(state)
    peer_segments = segment_dir(state)
    peer_segments.mkdir(parents=True, mode=0o700)
    peer_segments.chmod(0o700)
    quarantine = prune_quarantine_path(peer_segments)
    quarantine.mkdir(mode=0o700)

    with pytest.raises(JournalIntegrityError, match="orphaned"):
        journal.segment_state("hub-b")


@pytest.mark.parametrize("boundary_kind", ["segment-metadata", "quarantine-metadata", "listing"])
def test_retention_wraps_filesystem_metadata_and_listing_failures(
    tmp_path: Path, boundary_kind: str
) -> None:
    """Public recovery preserves its transaction after actual OS read constraints."""
    state, journal, checkpoint = _segmented_journal(tmp_path)
    peer_segments, _plan = _write_source_only_plan(state, journal, checkpoint)
    quarantine = prune_quarantine_path(peer_segments)
    quarantine.mkdir(mode=0o700)
    plan_bytes = prune_plan_path(peer_segments).read_bytes()
    segment_bytes = {path.name: path.read_bytes() for path in segment_paths(state)}
    boundary = (
        prune_plan_path(peer_segments)
        if boundary_kind == "quarantine-metadata"
        else manifest_path(state)
    )
    expected = {
        "segment-metadata": "metadata is unreadable",
        "quarantine-metadata": "cannot open prune quarantine",
        "listing": "quarantine is unreadable",
    }[boundary_kind]

    def constrain(producer_pid: int) -> None:
        if boundary_kind == "listing":
            _exhaust_native_descriptor_limit(producer_pid)
        else:
            peer_segments.chmod(0o600)

    try:
        _recover_after_native_descriptor_close(
            tmp_path,
            state,
            boundary=boundary,
            leased=False,
            expected=expected,
            mutate=constrain,
        )
    finally:
        peer_segments.chmod(0o700)
    assert prune_plan_path(peer_segments).read_bytes() == plan_bytes
    assert {path.name: path.read_bytes() for path in segment_paths(state)} == segment_bytes
    assert recover_prune(peer_segments, "hub-b") is True
    assert not quarantine.exists()
    assert not prune_plan_path(peer_segments).exists()
    assert [event.seq for event in journal.read_events("hub-b")] == [1, 2]
    assert journal.verified_checkpoint() == checkpoint


def test_orphaned_quarantine_metadata_failure_is_bounded(tmp_path: Path) -> None:
    """Refuse an inaccessible orphan without creating a plan or removing data."""
    state = tmp_path / "state"
    PeerJournal(state)
    peer_segments = segment_dir(state)
    assert recover_prune(peer_segments, "hub-b") is False
    assert not peer_segments.exists()
    peer_segments.mkdir(parents=True, mode=0o700)
    quarantine = prune_quarantine_path(peer_segments)
    quarantine.mkdir(mode=0o000)
    try:
        with pytest.raises(JournalIntegrityError, match="cannot open prune quarantine"):
            recover_prune(peer_segments, "hub-b")
    finally:
        quarantine.chmod(0o700)
    assert not prune_plan_path(peer_segments).exists()
    with pytest.raises(JournalIntegrityError, match="orphaned"):
        recover_prune(peer_segments, "hub-b")
    quarantine.rmdir()
    assert not quarantine.exists()
    assert not prune_plan_path(peer_segments).exists()
    assert recover_prune(peer_segments, "hub-b") is False


def test_recovery_rolls_back_a_plan_written_before_quarantine_creation(tmp_path: Path) -> None:
    """Roll back an uncommitted intent without changing checkpoint-covered history."""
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
        ("mode", "directory must be effective-user-owned mode 0700"),
        ("not-directory", "not a directory"),
        ("extra", "unplanned entries"),
        ("non-regular", "not a regular file"),
    ],
)
def test_source_transaction_corruption_fails_closed(tmp_path: Path, fault: str, match: str) -> None:
    """Refuse corrupt source-side transactions instead of guessing a recovery state."""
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


@pytest.mark.parametrize("leased", [False, True])
def test_target_transaction_refuses_a_removed_file_outside_quarantine(
    tmp_path: Path, leased: bool
) -> None:
    """A real committed prune cannot delete a duplicated retained segment on recovery."""
    state, journal, _checkpoint = _leave_target_transaction(
        tmp_path, removed_segments=0, leased=leased
    )
    peer_segments = segment_dir(state)
    held = next(prune_quarantine_path(peer_segments).iterdir())
    retained = peer_segments / held.name
    retained.write_bytes(held.read_bytes())
    retained.chmod(0o400)
    unchanged = retained.read_bytes()
    with pytest.raises(JournalIntegrityError, match="still retains"):
        if leased:
            with journal.writer_lock("recovery"):
                journal.read_events("hub-b")
        else:
            recover_prune(peer_segments, "hub-b")
    assert retained.read_bytes() == unchanged
    assert held.read_bytes() == unchanged
    assert prune_plan_path(peer_segments).exists()


def test_recovery_refuses_manifest_outside_source_and_target_states(tmp_path: Path) -> None:
    """Reject a manifest matching neither admitted side of the prune transaction."""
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


def test_prune_rejects_duplicate_peer_selection(tmp_path: Path) -> None:
    """Duplicate public peer selection fails before a prune transaction starts."""
    state, journal, _checkpoint = _segmented_journal(tmp_path)
    before = manifest_path(state).read_bytes()
    with pytest.raises(JournalIntegrityError, match="selection contains duplicates"):
        prune_before_checkpoint(journal, ["hub-b", "hub-b"])
    assert manifest_path(state).read_bytes() == before
    assert not prune_plan_path(segment_dir(state)).exists()


@pytest.mark.parametrize("leased", [False, True])
@pytest.mark.parametrize("phase", ["source", "postcommit"])
def test_prune_refuses_an_independent_process_manifest_mutation(
    tmp_path: Path, leased: bool, phase: str
) -> None:
    """A native manifest race is refused through the complete public prune chain."""
    child = """
import sys
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_retention import prune_before_checkpoint

journal = PeerJournal(sys.argv[1])
try:
    if sys.argv[2] == "leased":
        with journal.writer_lock("maintenance"):
            prune_before_checkpoint(journal)
    else:
        prune_before_checkpoint(journal)
except JournalIntegrityError as exc:
    assert sys.argv[3] and sys.argv[3] in str(exc), str(exc)
    print(exc)
else:
    assert not sys.argv[3], "externally changed manifest was accepted"
"""
    profile = "leased" if leased else "unleased"
    census_state, _census_journal, _census_checkpoint = _segmented_journal(tmp_path / "census")
    census_source_bytes = manifest_path(census_state).read_bytes()
    census_trace = tmp_path / "census.trace"
    census = subprocess.Popen(
        [
            "strace",
            "-qq",
            "-yy",
            "-o",
            str(census_trace),
            "-P",
            str(manifest_path(census_state)),
            "-e",
            "trace=read,fstat",
            sys.executable,
            "-c",
            child,
            str(census_state),
            profile,
            "",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        _stdout, stderr = census.communicate(timeout=HANG_GUARD_SECONDS)
    finally:
        if census.poll() is None:
            os.killpg(census.pid, signal.SIGKILL)
        census.communicate(timeout=HANG_GUARD_SECONDS)
    assert census.returncode == 0, stderr
    assert not stderr, stderr
    calls = census_trace.read_text().splitlines()
    read_pattern = re.compile(r"^read\(.*\)\s+= (\d+)")
    reads = [
        (index, int(match.group(1)))
        for index, line in enumerate(calls)
        if (match := read_pattern.match(line)) is not None
    ]
    source_reads = [index for index, count in reads if count == len(census_source_bytes)]
    target_size = len(manifest_path(census_state).read_bytes())
    assert target_size < len(census_source_bytes)
    target_reads = [index for index, count in reads if count == target_size]
    assert source_reads and len(target_reads) >= 2, calls
    assert max(source_reads) < min(target_reads), calls
    selected = source_reads[-1] if phase == "source" else target_reads[1]
    stat_pattern = re.compile(r"^fstat\(.*\)\s+= \d+")
    stats = [index for index, line in enumerate(calls) if stat_pattern.match(line)]
    selected_stat = [index for index in stats if index < selected][-1]
    ordinal = stats.index(selected_stat) + 1
    assert ordinal > 1

    state, journal, checkpoint = _segmented_journal(tmp_path / "race")
    source = journal.segment_state("hub-b").manifest
    target, _removed = source.prune_through(checkpoint.peers["hub-b"].sealed_chain_sha256)
    unchanged = source if phase == "source" else target
    changed = replace(unchanged, next_ordinal=unchanged.next_ordinal + 1).to_bytes()
    trace = tmp_path / "race.trace"
    expected = "source changed" if phase == "source" else "postcondition failed"
    process = subprocess.Popen(
        [
            "strace",
            "-qq",
            "-yy",
            "-o",
            str(trace),
            "-P",
            str(manifest_path(state)),
            "-e",
            "trace=read,fstat",
            "-e",
            f"inject=fstat:delay_enter=3s:when={ordinal}",
            sys.executable,
            "-c",
            child,
            str(state),
            profile,
            expected,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while True:
            assert process.poll() is None, "prune exited before the selected read"
            observed = (
                [line for line in trace.read_text().splitlines() if stat_pattern.match(line)]
                if trace.exists()
                else []
            )
            if len(observed) == ordinal - 1:
                break
            assert len(observed) < ordinal, "selected read finished before external mutation"
            assert time.monotonic() < deadline, "prune did not reach the selected read"
            time.sleep(0.005)
        assert manifest_path(state).read_bytes() == unchanged.to_bytes()
        manifest_path(state).write_bytes(changed)
        stdout, stderr = process.communicate(timeout=HANG_GUARD_SECONDS)
        assert process.returncode == 0, stderr
        assert not stderr, stderr
        assert expected in stdout
        assert "DELAYED" in trace.read_text()
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate(timeout=HANG_GUARD_SECONDS)
    assert manifest_path(state).read_bytes() == changed
    assert not prune_plan_path(segment_dir(state)).exists()
    assert not prune_quarantine_path(segment_dir(state)).exists()
    assert len(segment_paths(state)) == (2 if phase == "source" else 0)
    with journal.writer_lock("after-refusal"):
        assert journal.verified_checkpoint() == checkpoint


def test_the_multibatch_child_timeout_follows_the_measured_durable_work(tmp_path: Path) -> None:
    """A slow disk lengthens the crashing child's timeout; a fast one keeps the floor."""
    slow_ticks = iter([100.0, 100.0 + 0.020 * _DURABLE_PROBE_PAIRS])
    slow = _multibatch_child_timeout(tmp_path / "slow", clock=lambda: next(slow_ticks))
    assert slow == pytest.approx(_DURABLE_WORK_HEADROOM * 0.020 * MAX_PRUNE_PLAN_FILENAMES)
    probe = tmp_path / "slow" / "durable-probe"
    assert not list(probe.glob("pair-*"))
    assert not list((probe / "held").iterdir())

    fast_ticks = iter([100.0, 100.0 + 0.0001 * _DURABLE_PROBE_PAIRS])
    fast = _multibatch_child_timeout(tmp_path / "fast", clock=lambda: next(fast_ticks))
    assert fast == _MULTIBATCH_CHILD_FLOOR_SECONDS
