# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — state-directory writer-lock tests
"""Prove live contention, process-death recovery, and owner-only metadata."""

import json
import os
import stat
import subprocess  # nosec B404
import sys
import time
from types import SimpleNamespace

import pytest

from synapse_fleet import journal_lock as journal_lock_module
from synapse_fleet.journal_lock import JournalLockError, StateDirectoryLock
from synapse_fleet.peer_journal import PeerJournal


def _child_script():
    return """
import sys
import time
from pathlib import Path
from synapse_fleet.journal_lock import JournalLockError
from synapse_fleet.peer_journal import PeerJournal

state = Path(sys.argv[1])
marker = Path(sys.argv[2]) if len(sys.argv) > 2 else None
try:
    with PeerJournal(state).writer_lock("child-daemon"):
        if marker is not None:
            marker.write_text("locked", encoding="utf-8")
            time.sleep(60)
except JournalLockError as exc:
    print(exc, file=sys.stderr)
    raise SystemExit(3)
"""


def test_second_live_writer_is_refused_with_bounded_owner_metadata(tmp_path):
    journal = PeerJournal(tmp_path / "state")

    with journal.writer_lock("first-daemon") as held:
        metadata = json.loads(held.path.read_text())
        assert metadata["owner"] == "first-daemon"
        assert isinstance(metadata["pid"], int)
        assert isinstance(metadata["acquired_at"], float)
        assert stat.S_IMODE(held.path.stat().st_mode) == 0o600
        with pytest.raises(JournalLockError, match="live writer.*first-daemon"):
            with journal.writer_lock("second-daemon"):
                pytest.fail("second writer acquired the same state directory")


def test_real_competing_process_cannot_acquire_until_release(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(state)

    with journal.writer_lock("parent-daemon"):
        denied = subprocess.run(  # nosec B603
            [sys.executable, "-c", _child_script(), str(state)],
            check=False,
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        assert denied.returncode == 3
        assert "live writer" in denied.stderr

    acquired = subprocess.run(  # nosec B603
        [sys.executable, "-c", _child_script(), str(state)],
        check=False,
        capture_output=True,
        text=True,
        timeout=10.0,
    )
    assert acquired.returncode == 0


def test_sigkill_releases_kernel_lock_despite_stale_metadata(tmp_path):
    state = tmp_path / "state"
    PeerJournal(state)
    marker = tmp_path / "locked"
    process = subprocess.Popen(  # nosec B603
        [sys.executable, "-c", _child_script(), str(state), str(marker)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10.0
        while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        if not marker.exists():
            process.kill()
            _stdout, stderr = process.communicate(timeout=5.0)
            pytest.fail(f"child did not acquire lock: {stderr}")
        process.kill()
        process.wait(timeout=5.0)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5.0)

    with StateDirectoryLock(state, "replacement") as replacement:
        assert json.loads(replacement.path.read_text())["owner"] == "replacement"


def test_lock_rejects_blank_owner_reentry_and_propagates_body_errors(tmp_path):
    state = tmp_path / "state"
    PeerJournal(state)
    with pytest.raises(ValueError, match="owner"):
        StateDirectoryLock(state, " ")

    lock = StateDirectoryLock(state, "daemon")
    with lock:
        with pytest.raises(JournalLockError, match="already held"):
            lock.__enter__()

    with pytest.raises(RuntimeError, match="body"):
        with StateDirectoryLock(state, "daemon"):
            raise RuntimeError("body")


def test_lock_refuses_unwritable_state_directory(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    state.chmod(0o500)
    try:
        with pytest.raises(JournalLockError, match="cannot acquire"):
            with StateDirectoryLock(state, "daemon"):
                pytest.fail("writer lock acquired in an unwritable directory")
    finally:
        state.chmod(0o700)


def test_short_metadata_write_releases_the_failed_lock(tmp_path, monkeypatch):
    state = tmp_path / "state"
    PeerJournal(state)
    original_write = journal_lock_module.os.write
    calls = 0

    def short_first_write(file_descriptor, data):
        nonlocal calls
        calls += 1
        if calls == 1:
            payload = bytes(data)
            return original_write(file_descriptor, payload[: max(1, len(payload) // 2)])
        return original_write(file_descriptor, data)

    monkeypatch.setattr(journal_lock_module.os, "write", short_first_write)

    with pytest.raises(JournalLockError, match="short lock metadata write"):
        with StateDirectoryLock(state, "first"):
            pytest.fail("short metadata write acquired the lock")

    with StateDirectoryLock(state, "replacement"):
        pass


def test_contention_error_tolerates_unreadable_metadata(tmp_path, monkeypatch):
    state = tmp_path / "state"
    PeerJournal(state)
    first = StateDirectoryLock(state, "first")

    def refuse_metadata(_descriptor, _limit):
        raise OSError("metadata unavailable")

    with first:
        monkeypatch.setattr(journal_lock_module.os, "read", refuse_metadata)
        with pytest.raises(JournalLockError, match=r"live writer$"):
            with StateDirectoryLock(state, "second"):
                pytest.fail("second writer acquired the lock")


def test_writer_lock_refuses_symlink_without_altering_target(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    victim = tmp_path / "victim.json"
    victim.write_text("victim-content", encoding="utf-8")
    victim.chmod(0o644)
    (state / ".synapse-fleet.writer.lock").symlink_to(victim)

    with pytest.raises(JournalLockError, match="cannot acquire"):
        with StateDirectoryLock(state, "daemon"):
            pytest.fail("writer lock followed a symlink")

    assert victim.read_text(encoding="utf-8") == "victim-content"
    assert stat.S_IMODE(victim.stat().st_mode) == 0o644


def test_writer_lock_refuses_hardlink_and_fifo_without_altering_target(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    lock_path = state / ".synapse-fleet.writer.lock"
    victim = tmp_path / "victim.json"
    victim.write_text("victim-content", encoding="utf-8")
    victim.chmod(0o644)
    os.link(victim, lock_path)

    with pytest.raises(JournalLockError, match="exactly one link"):
        with StateDirectoryLock(state, "daemon"):
            pytest.fail("writer lock accepted a hard link")
    assert victim.read_text(encoding="utf-8") == "victim-content"
    assert stat.S_IMODE(victim.stat().st_mode) == 0o644

    lock_path.unlink()
    os.mkfifo(lock_path)
    with pytest.raises(JournalLockError, match="regular file"):
        with StateDirectoryLock(state, "daemon"):
            pytest.fail("writer lock accepted a FIFO")


def test_writer_lock_fails_closed_without_nofollow_support(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    monkeypatch.delattr(journal_lock_module.os, "O_NOFOLLOW")

    with pytest.raises(JournalLockError, match="no-follow"):
        with StateDirectoryLock(state, "daemon"):
            pytest.fail("writer lock opened without no-follow support")


def test_writer_lock_refuses_descriptor_owned_by_another_user(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    original_fstat = journal_lock_module.os.fstat

    def different_owner(descriptor):
        metadata = original_fstat(descriptor)
        return SimpleNamespace(
            st_mode=metadata.st_mode,
            st_nlink=metadata.st_nlink,
            st_uid=metadata.st_uid + 1,
        )

    monkeypatch.setattr(journal_lock_module.os, "fstat", different_owner)
    with pytest.raises(JournalLockError, match="effective user"):
        with StateDirectoryLock(state, "daemon"):
            pytest.fail("writer lock accepted a foreign-owned descriptor")


def test_unentered_lock_exit_is_a_no_op(tmp_path):
    state = tmp_path / "state"
    PeerJournal(state)
    lock = StateDirectoryLock(state, "daemon")

    assert lock.__exit__(None, None, None) is False
