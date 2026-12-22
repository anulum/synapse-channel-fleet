# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — public journal kernel custody and recovery journeys
"""Qualify public journal recovery using each host's actual filesystem kernel."""

from __future__ import annotations

import ctypes
import errno
import json
import os
import signal
import subprocess
import sys
from contextlib import nullcontext
from pathlib import Path

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.journal_atomic import ensure_owner_directory
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_lock import JournalLockError
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_retention import prune_before_checkpoint, recover_prune
from synapse_fleet.journal_windows import open_directory, open_subdirectory
from synapse_fleet.nt_file_api import native_file_api
from synapse_fleet.nt_file_ops import open_leaf_at
from synapse_fleet.peer_journal import PeerJournal

_HELD_WRITER = """
import json
import os
import sys
import time
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.peer_journal import PeerJournal
journal = PeerJournal(sys.argv[1], policy=JournalPolicy(segment_max_events=2))
with journal.writer_lock('owned-kernel-recovery-test'):
    events = [StoredEvent(seq, float(seq), EventKind.LEDGER_TASK,
        {'task_id': 'task', 'status': str(seq)}) for seq in range(1, 4)]
    assert journal.append_events('peer', events) == 3
    print(json.dumps({'pid': os.getpid(), 'parent_pid': os.getppid(), 'cursor': 3}), flush=True)
    time.sleep(30)
"""

_DIRECTORY_CREATOR = """
import json, os, sys, time
from pathlib import Path
from synapse_fleet.journal_atomic import ensure_owner_directory
state, barrier = Path(sys.argv[1]), Path(sys.argv[2])
print(json.dumps({'pid': os.getpid(), 'parent_pid': os.getppid()}), flush=True)
deadline = time.monotonic() + 10
while not barrier.exists():
    if time.monotonic() > deadline:
        raise RuntimeError('directory creator start deadline')
    time.sleep(0.005)
ensure_owner_directory(state, label='owned concurrent journal directory')
print('prepared', flush=True)
"""


def _event(seq: int) -> StoredEvent:
    """Build the stored ledger event consumed by the public native journal tests."""
    return StoredEvent(
        seq, float(seq), EventKind.LEDGER_TASK, {"task_id": "task", "status": str(seq)}
    )


def _kill_owned_worker(child: subprocess.Popen[str]) -> None:
    """Terminate and join only the subprocess launched by the current test."""
    if os.name == "nt":
        subprocess.run(
            ["taskkill.exe", "/PID", str(child.pid), "/T", "/F"],
            check=True,
            capture_output=True,
            timeout=HANG_GUARD_SECONDS,
        )
    else:
        child.kill()
    child.wait(timeout=HANG_GUARD_SECONDS)


def test_native_directory_namespace_refusal_preserves_existing_journal_state(
    tmp_path: Path,
) -> None:
    """Unsupported native anchors refuse before touching a real durable journal."""
    state = tmp_path / "namespace-control"
    journal = PeerJournal(state)
    assert journal.append_events("peer", [_event(1)]) == 1
    before = {str(p.relative_to(state)): p.read_bytes() for p in state.rglob("*") if p.is_file()}
    if os.name == "nt":
        rejected = [Path(state.anchor), Path(r"\\localhost\unqualified-share\journal")]
        for path in rejected:
            with pytest.raises(OSError) as refused:
                unexpected = open_directory(path, create=True)
                os.close(unexpected)
            assert refused.value.errno == errno.ENOTSUP
        api = native_file_api()
        drives = api.function("kernel", "GetLogicalDrives")
        drives.argtypes = []
        drives.restype = ctypes.c_uint32
        present = int(drives())
        api.check_boolean(present)
        absent = next(index for index in range(25, 1, -1) if not present & (1 << index))
        with pytest.raises(OSError):
            unexpected = open_directory(Path(f"{chr(65 + absent)}:\\unavailable-journal"))
            os.close(unexpected)
    else:
        with pytest.raises(OSError) as unsupported:
            open_directory(state)
        assert unsupported.value.errno == errno.ENOTSUP
    after = {str(p.relative_to(state)): p.read_bytes() for p in state.rglob("*") if p.is_file()}
    assert after == before
    assert journal.read_events("peer") == [_event(1)]


def test_native_child_read_refuses_unfinished_case_setup_and_creator_recovers(
    tmp_path: Path,
) -> None:
    """A reader refuses an actual unprepared child; explicit creation makes it usable."""
    state = tmp_path / "unfinished-child-parent"
    ensure_owner_directory(state, label="unfinished child fixture parent")
    if os.name == "nt":
        parent = open_directory(state)
        child = -1
        try:
            child = open_leaf_at(
                parent, "child", kind="directory", access="write", disposition="create"
            )
            native_file_api().set_information(child, ctypes.c_uint32(0), 71)
            os.fsync(child)
            os.close(child)
            child = -1
            with pytest.raises(OSError) as unprepared:
                unexpected = open_subdirectory(parent, "child")
                os.close(unexpected)
            assert unprepared.value.errno == errno.EPERM
            assert list((state / "child").iterdir()) == []
            child = open_subdirectory(parent, "child", create=True)
            assert os.fstat(child).st_ino == (state / "child").stat().st_ino
        finally:
            if child >= 0:
                os.close(child)
            os.close(parent)
    else:
        with pytest.raises(OSError) as unsupported:
            open_subdirectory(-1, "child")
        assert unsupported.value.errno == errno.ENOTSUP
        assert list(state.iterdir()) == []
    journal = PeerJournal(state / "child")
    with journal.writer_lock("after-child-setup"):
        assert journal.append_events("peer", [_event(1)]) == 1
    assert journal.read_events("peer") == [_event(1)]


def test_public_directory_creators_share_a_usable_owned_journal(tmp_path: Path) -> None:
    """Independent kernel-backed creators converge on one usable directory."""
    state = tmp_path / "concurrent-state" / "journal-root"
    barrier = tmp_path / "release-directory-creators"
    children: list[subprocess.Popen[str]] = []
    try:
        for _ in range(4):
            child = subprocess.Popen(
                [sys.executable, "-c", _DIRECTORY_CREATOR, str(state), str(barrier)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            children.append(child)
            assert child.stdout is not None
            ready = json.loads(child.stdout.readline())
            assert child.pid in {ready["pid"], ready["parent_pid"]}
        barrier.write_text("start", encoding="utf-8")
        for child in children:
            stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
            assert child.returncode == 0, stderr
            assert stderr == ""
            assert stdout.strip() == "prepared"
    finally:
        for child in children:
            if child.poll() is None:
                _kill_owned_worker(child)
            if child.stdout is not None:
                child.stdout.close()
            if child.stderr is not None:
                child.stderr.close()
    journal = PeerJournal(state)
    with journal.writer_lock("after-concurrent-creation"):
        assert journal.append_events("peer", [_event(1)]) == 1
    reopened = PeerJournal(state, create=False)
    assert reopened.read_events("peer") == [_event(1)]
    assert reopened.inspect("peer").healthy


def test_public_writer_process_death_releases_lease_and_preserves_durable_replay(
    tmp_path: Path,
) -> None:
    """Reacquire a killed writer's lease and replay every durable event before appending."""
    state = tmp_path / "crashed-writer"
    child = subprocess.Popen(
        [sys.executable, "-c", _HELD_WRITER, str(state)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert child.stdout is not None
        ready = json.loads(child.stdout.readline())
        assert ready["cursor"] == 3
        assert child.pid in {ready["pid"], ready["parent_pid"]}
        contender = PeerJournal(state, policy=JournalPolicy(segment_max_events=2), create=False)
        with pytest.raises(JournalLockError):
            with contender.writer_lock("competing-owner"):
                raise AssertionError("live writer exclusion failed")
        _kill_owned_worker(child)
        stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
        assert stdout == ""
        assert stderr == ""
        assert child.returncode is not None
        assert child.returncode != 0 if os.name == "nt" else child.returncode == -signal.SIGKILL
        recovered = PeerJournal(state, policy=JournalPolicy(segment_max_events=2), create=False)
        with recovered.writer_lock("recovered-owner"):
            assert recovered.cursor("peer") == 3
            assert recovered.read_events("peer") == [_event(seq) for seq in range(1, 4)]
            assert recovered.inspect("peer").healthy
            assert recovered.append_events("peer", [_event(4)]) == 4
            assert recovered.read_events("peer") == [_event(seq) for seq in range(1, 5)]
    finally:
        if child.poll() is None:
            _kill_owned_worker(child)
        if child.stdout is not None:
            child.stdout.close()
        if child.stderr is not None:
            child.stderr.close()


@pytest.mark.parametrize("leased", [False, True])
def test_public_checkpoint_prune_retains_state_fold_and_replays_new_suffix(
    tmp_path: Path, leased: bool
) -> None:
    """Both public prune profiles retain the checkpoint and replay their new suffix."""
    state = tmp_path / "pruned-journal"
    policy = JournalPolicy(segment_max_events=1)
    journal = PeerJournal(state, policy=policy)
    with journal.writer_lock("retention-owner") if leased else nullcontext():
        assert journal.append_events("peer", [_event(1)]) == 1
        assert journal.append_events("peer", [_event(2)]) == 2
        checkpoint = journal.create_checkpoint(clock=lambda: 3.0)
        reports = prune_before_checkpoint(journal)
        assert len(reports) == 1
        assert reports[0].segments_removed == 2
        assert reports[0].base_last_seq == 2
        assert reports[0].remaining_segments == 0
        assert journal.verified_checkpoint() == checkpoint
        assert journal.read_events("peer") == []
        assert journal.cursor("peer") == 2
        assert journal.append_events("peer", [_event(3)]) == 3
        plan = journal.replay_plan()
        assert plan.checkpoint == checkpoint
        assert plan.suffixes["peer"] == (_event(3),)
    recovered = PeerJournal(state, policy=policy, create=False)
    assert recovered.verified_checkpoint() == checkpoint
    assert recovered.replay_plan() == plan
    assert recovered.inspect("peer").healthy


def test_public_journal_refuses_redirected_state_without_mutating_target(tmp_path: Path) -> None:
    """Reject a redirected journal root while preserving the original journal bytes."""
    target = tmp_path / "journal-target"
    journal = PeerJournal(target)
    with journal.writer_lock("target-owner"):
        journal.append_events("peer", [_event(1)])
    redirected = tmp_path / "redirected-journal"
    if os.name == "nt":
        subprocess.run(
            ["cmd.exe", "/d", "/c", "mklink", "/J", str(redirected), str(target)],
            check=True,
            capture_output=True,
            timeout=HANG_GUARD_SECONDS,
        )
    else:
        redirected.symlink_to(target, target_is_directory=True)
    before = {str(p.relative_to(target)): p.read_bytes() for p in target.rglob("*") if p.is_file()}
    with pytest.raises(JournalIntegrityError):
        PeerJournal(redirected)
    after = {str(p.relative_to(target)): p.read_bytes() for p in target.rglob("*") if p.is_file()}
    assert after == before
    assert journal.read_events("peer") == [_event(1)]


def test_public_standalone_prune_recovery_preserves_an_absent_peer(tmp_path: Path) -> None:
    """Missing peer recovery reports no transaction and creates no state."""
    state = tmp_path / "absent-prune-peer"
    journal = PeerJournal(state)
    assert journal.append_events("existing", [_event(1)]) == 1
    before = {str(p.relative_to(state)): p.read_bytes() for p in state.rglob("*") if p.is_file()}
    missing = state / "journal" / "segments" / "absent"
    assert recover_prune(missing, "absent") is False
    assert not missing.exists()
    after = {str(p.relative_to(state)): p.read_bytes() for p in state.rglob("*") if p.is_file()}
    assert after == before
    assert journal.read_events("existing") == [_event(1)]
