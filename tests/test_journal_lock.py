# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — state-directory writer-lock tests
"""Prove live contention, process-death recovery, and owner-only metadata."""

import errno
import fcntl
import hashlib
import json
import os
import socket
import stat
import subprocess  # nosec B404
import sys
import threading
import time
from pathlib import Path

import pytest

from synapse_fleet.journal_lock import JournalLockError, StateDirectoryLock, StateRootDetached
from synapse_fleet.peer_journal import PeerJournal


def _child_script() -> str:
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


def test_second_live_writer_is_refused_with_bounded_owner_metadata(tmp_path: Path) -> None:
    journal = PeerJournal(tmp_path / "state")

    with journal.writer_lock("first-daemon") as held:
        metadata = json.loads(held.path.read_text())
        assert metadata["owner"] == "first-daemon"
        assert isinstance(metadata["pid"], int)
        assert isinstance(metadata["acquired_at"], float)
        assert stat.S_IMODE(held.path.stat().st_mode) == 0o600
        with pytest.raises(JournalLockError, match="active writer lease|live writer"):
            with journal.writer_lock("second-daemon"):
                pytest.fail("second writer acquired the same state directory")


def test_real_competing_process_cannot_acquire_until_release(tmp_path: Path) -> None:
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


def test_sigkill_releases_kernel_lock_despite_stale_metadata(tmp_path: Path) -> None:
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


def test_whole_root_swap_cannot_admit_second_writer(tmp_path: Path) -> None:
    state = tmp_path / "state"
    replacement = tmp_path / "replacement"
    retired = tmp_path / "retired"
    PeerJournal(state)
    PeerJournal(replacement)

    with StateDirectoryLock(state, "original") as held:
        with held.borrow_root() as descriptor:
            assert os.fstat(descriptor).st_ino == state.stat().st_ino
            assert held.root_identity == (os.fstat(descriptor).st_dev, os.fstat(descriptor).st_ino)
        state.rename(retired)
        replacement.rename(state)
        with pytest.raises(JournalLockError, match="live writer"):
            with StateDirectoryLock(state, "second"):
                pytest.fail("replacement root admitted a second live writer")
        with pytest.raises(StateRootDetached, match="detached"):
            held.check_attached()
        with pytest.raises(StateRootDetached, match="detached"):
            with held.borrow_root():
                pytest.fail("detached root admitted a new operation")
        assert not (state / ".synapse-fleet.writer.lock").exists()

    with StateDirectoryLock(state, "after-exit"):
        pass


def test_aba_swap_never_admits_two_writer_contexts(tmp_path: Path) -> None:
    state = tmp_path / "state"
    replacement = tmp_path / "replacement"
    retired = tmp_path / "retired"
    PeerJournal(state)
    PeerJournal(replacement)

    with StateDirectoryLock(state, "original") as held:
        state.rename(retired)
        replacement.rename(state)
        state.rename(replacement)
        retired.rename(state)
        held.check_attached()
        with pytest.raises(JournalLockError, match="live writer"):
            with StateDirectoryLock(state, "second"):
                pytest.fail("ABA swap admitted a second live writer")


def test_distinct_state_roots_under_one_parent_can_write_together(tmp_path: Path) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    PeerJournal(first)
    PeerJournal(second)
    with StateDirectoryLock(first, "first") as first_lease:
        with StateDirectoryLock(second, "second") as second_lease:
            first_lease.check_attached()
            second_lease.check_attached()
            assert first_lease.generation != second_lease.generation


def test_identity_socket_binds_without_accepting_connections(tmp_path: Path) -> None:
    state = tmp_path / "state"
    PeerJournal(state)
    identity = f"{os.geteuid()}\0{state.absolute()}".encode()
    name = "\0synapse-fleet-writer:" + hashlib.sha256(identity).hexdigest()
    with StateDirectoryLock(state, "daemon"):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            assert client.connect_ex(name) == errno.ECONNREFUSED


def test_exec_child_does_not_keep_identity_mutex_after_parent_release(tmp_path: Path) -> None:
    state = tmp_path / "state"
    PeerJournal(state)
    with StateDirectoryLock(state, "parent"):
        child = subprocess.Popen(  # nosec B603
            [sys.executable, "-c", "import time; time.sleep(5)"],
            close_fds=False,
        )
        assert child.poll() is None
    try:
        assert child.poll() is None
        with StateDirectoryLock(state, "replacement"):
            pass
    finally:
        child.terminate()
        child.wait(timeout=5.0)


def test_sigkill_parent_frees_identity_mutex_while_exec_child_lives(tmp_path: Path) -> None:
    state = tmp_path / "state"
    PeerJournal(state)
    marker = tmp_path / "child-pid"
    parent_script = """
import subprocess
import sys
import time
from pathlib import Path
from synapse_fleet.journal_lock import StateDirectoryLock

with StateDirectoryLock(sys.argv[1], "parent"):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], close_fds=False)
    Path(sys.argv[2]).write_text(str(child.pid), encoding="ascii")
    time.sleep(30)
"""
    parent = subprocess.Popen(  # nosec B603
        [sys.executable, "-c", parent_script, str(state), str(marker)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    child_pid = None
    try:
        deadline = time.monotonic() + 10.0
        while not marker.exists() and parent.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        if not marker.exists():
            _stdout, stderr = parent.communicate(timeout=5.0)
            pytest.fail(f"parent did not acquire lock and spawn child: {stderr}")
        child_pid = int(marker.read_text(encoding="ascii"))
        os.kill(child_pid, 0)
        parent.kill()
        parent.wait(timeout=5.0)
        os.kill(child_pid, 0)
        with StateDirectoryLock(state, "replacement"):
            os.kill(child_pid, 0)
    finally:
        if parent.poll() is None:
            parent.kill()
            parent.wait(timeout=5.0)
        if child_pid is not None:
            try:
                os.kill(child_pid, 9)
            except ProcessLookupError:
                pass


def test_old_root_local_flock_refuses_new_binary_admission(tmp_path: Path) -> None:
    state = tmp_path / "state"
    PeerJournal(state)
    descriptor = os.open(state / ".synapse-fleet.writer.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(JournalLockError, match="live writer"):
            with StateDirectoryLock(state, "new"):
                pytest.fail("new writer bypassed an old root-local flock")
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)
    with StateDirectoryLock(state, "new"):
        pass


# A bind-mount alias shares the root inode but has a distinct path mutex key.
# Its privileged bind-mount proof is separate; these aliases do not replace it.
def test_proc_fd_alias_cannot_bypass_identity_or_root_lock(tmp_path: Path) -> None:
    state = tmp_path / "state"
    PeerJournal(state)
    parent_descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        alias = f"/proc/self/fd/{parent_descriptor}/state"
        with StateDirectoryLock(state, "canonical"):
            with pytest.raises(JournalLockError, match="cannot acquire"):
                with StateDirectoryLock(alias, "alias"):
                    pytest.fail("proc-fd alias admitted another live writer")
    finally:
        os.close(parent_descriptor)


def test_symlinked_parent_alias_is_refused_without_following_it(tmp_path: Path) -> None:
    parent = tmp_path / "real-parent"
    state = parent / "state"
    PeerJournal(state)
    alias_parent = tmp_path / "alias-parent"
    alias_parent.symlink_to(parent, target_is_directory=True)

    with StateDirectoryLock(state, "canonical"):
        with pytest.raises(JournalLockError, match="cannot acquire"):
            with StateDirectoryLock(alias_parent / "state", "alias"):
                pytest.fail("symlinked parent admitted another writer")
    assert alias_parent.is_symlink()


def test_dotdot_alias_has_the_same_identity_mutex(tmp_path: Path) -> None:
    state = tmp_path / "state"
    PeerJournal(state)
    (tmp_path / "through").mkdir(mode=0o700)
    alias = tmp_path / "through" / ".." / "state"

    with StateDirectoryLock(state, "canonical"):
        with pytest.raises(JournalLockError, match="live writer"):
            with StateDirectoryLock(alias, "alias"):
                pytest.fail("dotdot alias admitted another writer")


def test_parent_replacement_latches_detachment(tmp_path: Path) -> None:
    parent = tmp_path / "parent"
    state = parent / "state"
    PeerJournal(state)
    with StateDirectoryLock(state, "writer") as held:
        parent.rename(tmp_path / "retired-parent")
        with pytest.raises(StateRootDetached, match="detached"):
            held.check_attached()
        with pytest.raises(StateRootDetached, match="detached"):
            held.check_attached()


def test_recreated_parent_is_detected_even_when_root_name_exists(tmp_path: Path) -> None:
    parent = tmp_path / "parent"
    state = parent / "state"
    PeerJournal(state)
    with StateDirectoryLock(state, "writer") as held:
        parent.rename(tmp_path / "retired-parent")
        PeerJournal(state)
        with pytest.raises(StateRootDetached, match="parent is detached"):
            held.check_attached()
        with pytest.raises(JournalLockError, match="live writer"):
            with StateDirectoryLock(state, "replacement"):
                pytest.fail("replacement parent admitted another writer")


def test_lease_exit_waits_for_borrower_and_refuses_new_work(tmp_path: Path) -> None:
    state = tmp_path / "state"
    PeerJournal(state)
    lock = StateDirectoryLock(state, "writer")
    lock.__enter__()
    closed = threading.Event()

    def close_lease() -> None:
        lock.__exit__(None, None, None)
        closed.set()

    try:
        with lock.borrow_root() as descriptor:
            closer = threading.Thread(target=close_lease)
            closer.start()
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                try:
                    lock.check_attached()
                except JournalLockError as exc:
                    assert "closing" in str(exc)
                    break
                time.sleep(0.01)
            else:
                pytest.fail("lease exit did not begin closing")
            assert not closed.is_set()
            assert os.fstat(descriptor).st_ino == state.stat().st_ino
            with pytest.raises(JournalLockError, match="closing"):
                with lock.borrow_root():
                    pytest.fail("closing lease admitted a borrower")
        closer.join(timeout=5.0)
        assert closed.is_set()
        with StateDirectoryLock(state, "replacement"):
            pass
    finally:
        if not closed.is_set():
            lock.__exit__(None, None, None)


def test_lock_rejects_blank_owner_reentry_and_propagates_body_errors(tmp_path: Path) -> None:
    state = tmp_path / "state"
    PeerJournal(state)
    with pytest.raises(ValueError, match="owner"):
        StateDirectoryLock(state, " ")

    lock = StateDirectoryLock(state, "daemon")
    with pytest.raises(JournalLockError, match="not active"):
        lock.check_attached()
    with lock:
        with pytest.raises(JournalLockError, match="already held"):
            lock.__enter__()

    with pytest.raises(RuntimeError, match="body"):
        with StateDirectoryLock(state, "daemon"):
            raise RuntimeError("body")


def test_lock_refuses_unwritable_state_directory(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    state.chmod(0o500)
    try:
        with pytest.raises(JournalLockError, match="cannot acquire"):
            with StateDirectoryLock(state, "daemon"):
                pytest.fail("writer lock acquired in an unwritable directory")
    finally:
        state.chmod(0o700)


def test_short_metadata_write_releases_the_failed_lock(tmp_path: Path) -> None:
    state = tmp_path / "state"
    PeerJournal(state)
    child = """
import resource
import sys
from synapse_fleet.journal_lock import JournalLockError, StateDirectoryLock

original_limit = resource.getrlimit(resource.RLIMIT_FSIZE)
resource.setrlimit(resource.RLIMIT_FSIZE, (1, original_limit[1]))
try:
    with StateDirectoryLock(sys.argv[1], "first"):
        raise AssertionError("short metadata write acquired the lock")
except JournalLockError as exc:
    assert "short lock metadata write: 1/" in str(exc), str(exc)
    print(exc)
resource.setrlimit(resource.RLIMIT_FSIZE, original_limit)
with StateDirectoryLock(sys.argv[1], "replacement"):
    pass
"""
    failed = subprocess.run(  # nosec B603
        [sys.executable, "-c", child, str(state)],
        check=False,
        capture_output=True,
        text=True,
        timeout=10.0,
    )
    assert failed.returncode == 0, failed.stderr
    assert "short lock metadata write: 1/" in failed.stdout
    with StateDirectoryLock(state, "parent-replacement"):
        pass


@pytest.mark.parametrize("denied_syscall", ["read", "bind"])
def test_writer_lock_refuses_kernel_denied_syscalls(tmp_path: Path, denied_syscall: str) -> None:
    state = tmp_path / "state"
    PeerJournal(state)
    child = """
import ctypes
import errno
import fcntl
import os
import sys
from synapse_fleet.journal_lock import JournalLockError, StateDirectoryLock

class Comparison(ctypes.Structure):
    _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_int),
                ("datum_a", ctypes.c_uint64), ("datum_b", ctypes.c_uint64)]

native = ctypes.CDLL("libseccomp.so.2", use_errno=True)
native.seccomp_init.argtypes = [ctypes.c_uint32]
native.seccomp_init.restype = ctypes.c_void_p
native.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
native.seccomp_syscall_resolve_name.restype = ctypes.c_int
native.seccomp_rule_add_array.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                        ctypes.c_int, ctypes.c_uint, ctypes.POINTER(Comparison)]
native.seccomp_rule_add_array.restype = ctypes.c_int
native.seccomp_load.argtypes = [ctypes.c_void_p]
native.seccomp_load.restype = ctypes.c_int
native.seccomp_release.argtypes = [ctypes.c_void_p]
context = native.seccomp_init(0x7fff0000)
assert context
try:
    denied_syscall = sys.argv[2]
    # The actual kernel filter denies metadata reads or identity-socket binding.
    condition = Comparison(2, 4, 201, 0)
    syscall = native.seccomp_syscall_resolve_name(denied_syscall.encode("ascii"))
    assert syscall >= 0
    count = 1 if denied_syscall == "read" else 0
    error = errno.EIO if denied_syscall == "read" else errno.EACCES
    assert native.seccomp_rule_add_array(context, 0x00050000 | error,
                                         syscall, count, ctypes.byref(condition)) == 0
    descriptor = os.open(sys.argv[1] + "/.synapse-fleet.writer.lock", os.O_RDWR)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert native.seccomp_load(context) == 0
        if denied_syscall == "read":
            try:
                os.read(descriptor, 201)
            except OSError as exc:
                assert exc.errno == errno.EIO
            else:
                raise AssertionError("kernel did not enforce read denial")
        try:
            with StateDirectoryLock(sys.argv[1], "contender"):
                raise AssertionError("second writer acquired the lock")
        except JournalLockError as exc:
            if denied_syscall == "read":
                assert str(exc) == "state directory already has a live writer", str(exc)
            else:
                assert "cannot acquire" in str(exc) and "Permission denied" in str(exc), str(exc)
        fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)
    if denied_syscall == "read":
        with StateDirectoryLock(sys.argv[1], "replacement"):
            pass
finally:
    native.seccomp_release(context)
"""
    lock_path = state / ".synapse-fleet.writer.lock"
    lock_path.write_text("original owner metadata", encoding="ascii")
    lock_path.chmod(0o600)
    denied = subprocess.run(  # nosec B603
        [sys.executable, "-c", child, str(state), denied_syscall],
        check=False,
        capture_output=True,
        text=True,
        timeout=10.0,
    )
    assert denied.returncode == 0, denied.stderr
    with StateDirectoryLock(state, "parent-replacement"):
        pass


# O_NOFOLLOW is an immutable capability of the supported POSIX runtime;
# deleting the Python constant cannot reproduce an unsupported kernel.
# The following real symlink refusal is the nearest supported-host behaviour.
# Foreign ownership needs privileged provisioning, unavailable to this suite.
# A retained owner-run proof exercises a real foreign-owned lock after open
# on the unchanged production source; its byte-bound receipt is kept private.
def test_writer_lock_refuses_symlink_without_altering_target(tmp_path: Path) -> None:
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


def test_writer_lock_refuses_hardlink_and_fifo_without_altering_target(tmp_path: Path) -> None:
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


def test_unentered_lock_exit_is_a_no_op(tmp_path: Path) -> None:
    state = tmp_path / "state"
    PeerJournal(state)
    lock = StateDirectoryLock(state, "daemon")

    assert lock.__exit__(None, None, None) is False
