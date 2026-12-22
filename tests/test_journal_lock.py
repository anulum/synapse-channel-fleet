# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — state-directory writer-lock tests
"""Prove live contention, process-death recovery, and owner-only metadata."""

import base64
import errno
import fcntl
import hashlib
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import sysconfig
import threading
import time
import uuid
from pathlib import Path

import pytest
from coverage import Coverage, CoverageData

from hang_guard import HANG_GUARD_SECONDS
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
    """Expose bounded private owner metadata while refusing a simultaneous writer."""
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
    """Keep a competing process excluded until the original writer releases its lease."""
    state = tmp_path / "state"
    journal = PeerJournal(state)

    with journal.writer_lock("parent-daemon"):
        denied = subprocess.run(
            [sys.executable, "-c", _child_script(), str(state)],
            check=False,
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )
        assert denied.returncode == 3
        assert "live writer" in denied.stderr

    acquired = subprocess.run(
        [sys.executable, "-c", _child_script(), str(state)],
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert acquired.returncode == 0


def test_sigkill_releases_kernel_lock_despite_stale_metadata(tmp_path: Path) -> None:
    """Recover the real killed writer lease and close the parent-owned stderr pipe."""
    state = tmp_path / "state"
    PeerJournal(state)
    marker = tmp_path / "locked"
    process = subprocess.Popen(
        [sys.executable, "-c", _child_script(), str(state), str(marker)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        if not marker.exists():
            process.kill()
            _stdout, stderr = process.communicate(timeout=HANG_GUARD_SECONDS)
            pytest.fail(f"child did not acquire lock: {stderr}")
        process.kill()
        process.wait(timeout=HANG_GUARD_SECONDS)
    finally:
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=HANG_GUARD_SECONDS)

    with StateDirectoryLock(state, "replacement") as replacement:
        assert json.loads(replacement.path.read_text())["owner"] == "replacement"


def test_whole_root_swap_cannot_admit_second_writer(tmp_path: Path) -> None:
    """Latch root detachment and retain writer exclusion across a directory replacement."""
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
    """Preserve exclusive admission while the original root is moved away and restored."""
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


@pytest.mark.parametrize("replace_parent", [False, True])
def test_writer_admission_refuses_an_independent_process_root_replacement(
    tmp_path: Path, replace_parent: bool
) -> None:
    """A real path replacement during metadata sync refuses admission and frees the lease."""
    parent = tmp_path / "parent"
    state = parent / "state"
    replacement_parent = tmp_path / "replacement-parent"
    replacement = replacement_parent / "state"
    retired = tmp_path / "retired"
    PeerJournal(state)
    PeerJournal(replacement)
    sentinel = replacement / "sentinel"
    sentinel.write_bytes(b"replacement untouched")
    trace = tmp_path / "admission.trace"
    child = """
import sys
from synapse_fleet.journal_lock import StateDirectoryLock, StateRootDetached

try:
    with StateDirectoryLock(sys.argv[1], "admission-child"):
        raise AssertionError("changed root was admitted")
except StateRootDetached as exc:
    assert str(exc) == "state root changed during writer admission", str(exc)
    print(exc)
"""
    # Only delay the real fsync; the parent changes actual filesystem identities.
    process = subprocess.Popen(
        [
            "strace",
            "-qq",
            "-o",
            str(trace),
            "-e",
            "trace=fsync",
            "-e",
            "inject=fsync:delay_enter=3s:when=1",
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
        lock_path = state / ".synapse-fleet.writer.lock"
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while True:
            assert process.poll() is None, "admission child exited before metadata was written"
            try:
                metadata = json.loads(lock_path.read_bytes())
            except (FileNotFoundError, json.JSONDecodeError):
                assert time.monotonic() < deadline, "lock metadata was not written"
                time.sleep(0.01)
                continue
            assert metadata["owner"] == "admission-child"
            break
        if replace_parent:
            parent.rename(retired)
            replacement_parent.rename(parent)
            original_state = retired / "state"
        else:
            state.rename(retired)
            replacement.rename(state)
            original_state = retired
        stdout, stderr = process.communicate(timeout=HANG_GUARD_SECONDS)
        assert process.returncode == 0, stderr
        assert "state root changed during writer admission" in stdout
        assert "DELAYED" in trace.read_text()
        assert not (state / ".synapse-fleet.writer.lock").exists()
        assert (state / "sentinel").read_bytes() == b"replacement untouched"
        with StateDirectoryLock(state, "replacement-writer") as held:
            held.check_attached()
        with StateDirectoryLock(original_state, "retired-writer") as held:
            held.check_attached()
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate(timeout=HANG_GUARD_SECONDS)


def test_distinct_state_roots_under_one_parent_can_write_together(tmp_path: Path) -> None:
    """Allow independent state roots to hold distinct writer generations concurrently."""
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
    """Reserve the identity mutex without exposing a listening socket."""
    state = tmp_path / "state"
    PeerJournal(state)
    identity = f"{os.geteuid()}\0{state.absolute()}".encode()
    name = "\0synapse-fleet-writer:" + hashlib.sha256(identity).hexdigest()
    with StateDirectoryLock(state, "daemon"):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            assert client.connect_ex(name) == errno.ECONNREFUSED


def test_exec_child_does_not_keep_identity_mutex_after_parent_release(tmp_path: Path) -> None:
    """Release the identity mutex despite a surviving child that has executed new code."""
    state = tmp_path / "state"
    PeerJournal(state)
    with StateDirectoryLock(state, "parent"):
        child = subprocess.Popen(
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
        child.wait(timeout=HANG_GUARD_SECONDS)


@pytest.mark.parametrize("interrupt_during_spawn", [False, True])
def test_sigkill_parent_frees_identity_mutex_while_exec_child_lives(
    tmp_path: Path, interrupt_during_spawn: bool
) -> None:
    """An owned subreaper proves parent death frees the lock and reaps its exec child."""
    state = tmp_path / "state"
    PeerJournal(state)
    marker = tmp_path / "child-pid"
    supervisor_script = r'''
import ctypes
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from synapse_fleet.journal_lock import StateDirectoryLock

libc = ctypes.CDLL(None, use_errno=True)
assert libc.prctl(36, 1, 0, 0, 0) == 0, ctypes.get_errno()  # PR_SET_CHILD_SUBREAPER

class SupervisorInterrupted(BaseException):
    """Interruption that no library handler of OSError can swallow.

    TimeoutError is an OSError: when the signal lands inside Popen.poll, its
    ``except OSError`` around waitpid would discard it and the supervisor would
    finish as if never interrupted.
    """

def interrupted(signum, frame):
    """Turn supervisor timeout or termination into bounded descendant cleanup."""
    raise SupervisorInterrupted("owned supervisor interrupted")

signal.signal(signal.SIGTERM, interrupted)
signal.signal(signal.SIGALRM, interrupted)
signal.alarm(20)
parent_script = """
import subprocess
import sys
import time
from pathlib import Path
from synapse_fleet.journal_lock import StateDirectoryLock
with StateDirectoryLock(sys.argv[1], "parent"):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], close_fds=False)
    # Publish atomically: the watcher polls for the file and must never read it empty.
    staged = Path(sys.argv[2] + ".tmp")
    staged.write_text(str(child.pid), encoding="ascii")
    staged.replace(sys.argv[2])
    time.sleep(30)
"""
marker = Path(sys.argv[2])
parent = None
child_pid = None
try:
    parent = subprocess.Popen(
        [sys.executable, "-c", parent_script, sys.argv[1], sys.argv[2]],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 10
    while not marker.exists():
        assert parent.poll() is None, "parent exited before spawning its child"
        assert time.monotonic() < deadline, "parent did not spawn its child"
        time.sleep(0.005)
    child_pid = int(marker.read_text(encoding="ascii"))
    os.kill(child_pid, 0)
    parent.kill()
    assert parent.wait(timeout=5) == -signal.SIGKILL
    assert os.waitpid(child_pid, os.WNOHANG) == (0, 0), "exec child was not live/adopted"
    with StateDirectoryLock(sys.argv[1], "replacement"):
        assert os.waitpid(child_pid, os.WNOHANG) == (0, 0)
    os.kill(child_pid, signal.SIGKILL)
    deadline = time.monotonic() + 5
    while True:
        waited, status = os.waitpid(child_pid, os.WNOHANG)
        if waited:
            assert waited == child_pid and os.waitstatus_to_exitcode(status) == -signal.SIGKILL
            break
        assert time.monotonic() < deadline, "exec child did not terminate"
        time.sleep(0.005)
    print(json.dumps({"parent": parent.pid, "child": child_pid, "reaped": True}))
finally:
    signal.alarm(0)
    if parent is not None:
        if parent.poll() is None:
            parent.kill()
        parent.wait(timeout=5)
    # Also covers interrupted Popen before assignment and a failed marker write.
    # Only this supervisor's actual children are eligible for termination/reaping.
    children = Path(f"/proc/self/task/{os.getpid()}/children")
    deadline = time.monotonic() + 5
    while True:
        owned = [int(pid) for pid in children.read_text().split()]
        if not owned:
            break
        for pid in owned:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                pass
        assert time.monotonic() < deadline, "owned descendant cleanup did not finish"
        time.sleep(0.005)
    print(json.dumps({"cleanup_complete": True}), flush=True)
'''
    supervisor = subprocess.Popen(
        [sys.executable, "-c", supervisor_script, str(state), str(marker)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        if interrupt_during_spawn:
            children = Path(f"/proc/{supervisor.pid}/task/{supervisor.pid}/children")
            deadline = time.monotonic() + HANG_GUARD_SECONDS
            while not children.exists() or not children.read_text().strip():
                assert supervisor.poll() is None, "supervisor exited before parent creation"
                assert time.monotonic() < deadline, "supervisor did not create its parent"
                time.sleep(0.0001)
            supervisor.terminate()
        stdout, stderr = supervisor.communicate(timeout=HANG_GUARD_SECONDS)
        results = [json.loads(line) for line in stdout.splitlines()]
        assert results[-1] == {"cleanup_complete": True}
        if interrupt_during_spawn:
            assert supervisor.returncode == 1, stderr
            assert "owned supervisor interrupted" in stderr
        else:
            assert supervisor.returncode == 0, stderr
            assert not stderr, stderr
            assert results[0]["child"] == int(marker.read_text(encoding="ascii"))
            assert results[0]["reaped"] is True
    finally:
        if supervisor.poll() is None:
            supervisor.terminate()
            try:
                supervisor.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(supervisor.pid, signal.SIGKILL)
                supervisor.communicate(timeout=HANG_GUARD_SECONDS)


def test_old_root_local_flock_refuses_new_binary_admission(tmp_path: Path) -> None:
    """Respect an older binary's root-local flock when admitting a new writer."""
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
    """Refuse a proc-fd alias that would otherwise bypass the root's writer exclusion."""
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
    """Reject a redirected parent while preserving the alias itself."""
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
    """Resolve dot-dot paths to the same writer identity and refuse duplicate admission."""
    state = tmp_path / "state"
    PeerJournal(state)
    (tmp_path / "through").mkdir(mode=0o700)
    alias = tmp_path / "through" / ".." / "state"

    with StateDirectoryLock(state, "canonical"):
        with pytest.raises(JournalLockError, match="live writer"):
            with StateDirectoryLock(alias, "alias"):
                pytest.fail("dotdot alias admitted another writer")


def test_parent_replacement_latches_detachment(tmp_path: Path) -> None:
    """Keep a lease detached after its parent namespace is replaced."""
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
    """Detect replacement parent identity despite a plausible state-root pathname."""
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
    """Keep borrowed descriptors valid during closing while rejecting new borrowers."""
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
            deadline = time.monotonic() + HANG_GUARD_SECONDS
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
        closer.join(timeout=HANG_GUARD_SECONDS)
        assert closed.is_set()
        with StateDirectoryLock(state, "replacement"):
            pass
    finally:
        if not closed.is_set():
            lock.__exit__(None, None, None)


def test_lock_refuses_unwritable_state_directory(tmp_path: Path) -> None:
    """Refuse writer admission when the state directory denies lock creation."""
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
    """Release failed admission after a short owner-metadata write."""
    state = tmp_path / "state"
    PeerJournal(state)
    child = """
import resource
import sys
from synapse_fleet.journal_lock import JournalLockError, StateDirectoryLock

original_limit = resource.getrlimit(resource.RLIMIT_FSIZE)
resource.setrlimit(resource.RLIMIT_FSIZE, (1, original_limit[1]))
try:
    try:
        with StateDirectoryLock(sys.argv[1], "first"):
            raise AssertionError("short metadata write acquired the lock")
    except JournalLockError as exc:
        message = str(exc)
        cause = str(exc.__context__)
finally:
    # Restore the owning process's real limit even if a contract assertion fails,
    # so its independent coverage writer can still preserve the original result.
    resource.setrlimit(resource.RLIMIT_FSIZE, original_limit)
assert message == "cannot acquire state-directory writer lock", message
assert "short lock metadata write: 1/" in cause, cause
print(message)
with StateDirectoryLock(sys.argv[1], "replacement"):
    pass
"""
    failed = subprocess.run(
        [sys.executable, "-c", child, str(state)],
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert failed.returncode == 0, failed.stderr
    assert failed.stdout.strip() == "cannot acquire state-directory writer lock"
    with StateDirectoryLock(state, "parent-replacement"):
        pass


@pytest.mark.parametrize("denied_syscall", ["read", "bind"])
def test_writer_lock_refuses_kernel_denied_syscalls(tmp_path: Path, denied_syscall: str) -> None:
    """Exercise bounded lock refusals under actual kernel read and bind denials."""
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
                assert str(exc) == "cannot acquire state-directory writer lock", str(exc)
                assert isinstance(exc.__context__, OSError)
                assert exc.__context__.errno == errno.EACCES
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
    denied = subprocess.run(
        [sys.executable, "-c", child, str(state), denied_syscall],
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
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
    """Reject a symlinked writer lock without changing its target's bytes or mode."""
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
    """Reject multiply linked and FIFO locks while preserving unrelated target data."""
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    lock_path = state / ".synapse-fleet.writer.lock"
    victim = tmp_path / "victim.json"
    victim.write_text("victim-content", encoding="utf-8")
    victim.chmod(0o644)
    os.link(victim, lock_path)

    with pytest.raises(JournalLockError, match="cannot acquire state-directory writer lock"):
        with StateDirectoryLock(state, "daemon"):
            pytest.fail("writer lock accepted a hard link")
    assert victim.read_text(encoding="utf-8") == "victim-content"
    assert stat.S_IMODE(victim.stat().st_mode) == 0o644

    lock_path.unlink()
    os.mkfifo(lock_path)
    with pytest.raises(JournalLockError, match="cannot acquire state-directory writer lock"):
        with StateDirectoryLock(state, "daemon"):
            pytest.fail("writer lock accepted a FIFO")


def test_unentered_lock_exit_is_a_no_op(tmp_path: Path) -> None:
    """Permit cleanup of a lock object that never acquired writer ownership."""
    state = tmp_path / "state"
    PeerJournal(state)
    lock = StateDirectoryLock(state, "daemon")

    assert lock.__exit__(None, None, None) is False


def test_public_writer_lock_refuses_real_foreign_owner_in_private_container() -> None:
    """Reject a real foreign UID and persist genuine container coverage without host writes."""
    image = "python@sha256:392307d22300de8b5986851a12d9176dfc0fc073e65bf6523ebd7dcbeb23564e"
    source = Path(__file__).resolve().parents[1] / "src"
    packages = Path(sysconfig.get_paths()["purelib"]).resolve()
    owner_uid, owner_gid = os.geteuid(), os.getegid()
    assert owner_uid > 0, "the fixture requires an ordinary non-root test runner"
    name = "fleet-journal-foreign-" + uuid.uuid4().hex
    script = r"""
import base64
import errno
import hashlib
import importlib
import json
import os
import stat
import sys
from pathlib import Path

uid, gid = int(sys.argv[1]), int(sys.argv[2])
state = Path("/proof/state")
state.mkdir(mode=0o700)
lock = state / ".synapse-fleet.writer.lock"
lock.write_bytes(b"foreign owner sentinel")
lock.chmod(0o666)
before = lock.stat()
assert before.st_uid == 0 and before.st_nlink == 1 and stat.S_ISREG(before.st_mode)
os.chown(state, uid, gid)
os.setgroups([])
os.setgid(gid)
os.setuid(uid)
assert os.geteuid() == uid and uid != 0
importlib.invalidate_caches()
from coverage import Coverage
coverage = Coverage(data_file="/proof/coverage", branch=True, source=["synapse_fleet.journal_lock"])
coverage.start()
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.journal_lock import JournalLockError
journal = PeerJournal(state)
try:
    with journal.writer_lock("real-foreign-owner"):
        raise AssertionError("foreign owner admitted")
except JournalLockError as exc:
    assert str(exc) == "cannot acquire state-directory writer lock", str(exc)
    assert isinstance(exc.__context__, OSError) and exc.__context__.errno == errno.EPERM
assert lock.read_bytes() == b"foreign owner sentinel"
assert lock.stat().st_uid == 0
assert stat.S_IMODE(lock.stat().st_mode) == 0o666
# Same public writer succeeds after the ordinary user removes its own directory entry.
lock.unlink()
with journal.writer_lock("after-foreign-refusal") as held:
    held.check_attached()
assert lock.stat().st_uid == uid
coverage.stop()
source = Path(sys.argv[3]) / "synapse_fleet/journal_lock.py"
print(json.dumps({"result": "FOREIGN_OWNER_PUBLIC_PASS", "euid": uid,
                  "foreign_uid": before.st_uid,
                  "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                  "coverage": base64.b64encode(coverage.get_data().dumps()).decode("ascii")}))
"""
    process = subprocess.Popen(
        [
            "docker",
            "run",
            "--rm",
            "--pull",
            "never",
            "--name",
            name,
            "--network",
            "none",
            "--read-only",
            "--pids-limit",
            "32",
            "--memory",
            "256m",
            "--tmpfs",
            "/proof:rw,noexec,nosuid,size=32m",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "CHOWN",
            "--cap-add",
            "SETUID",
            "--cap-add",
            "SETGID",
            "--security-opt",
            "no-new-privileges",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--env",
            "COVERAGE_CORE=pytrace",
            "--env",
            f"PYTHONPATH={source}:{packages}",
            "--mount",
            f"type=bind,src={source},dst={source},readonly",
            "--mount",
            f"type=bind,src={packages},dst={packages},readonly",
            "-i",
            image,
            "python",
            "-",
            str(owner_uid),
            str(owner_gid),
            str(source),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        stdout, stderr = process.communicate(script, timeout=60)
        assert process.returncode == 0, stderr
        assert not stderr, stderr
        result = json.loads(stdout)
        assert result["result"] == "FOREIGN_OWNER_PUBLIC_PASS"
        assert result["euid"] == owner_uid and result["foreign_uid"] == 0
        assert (
            result["source_sha256"]
            == hashlib.sha256((source / "synapse_fleet/journal_lock.py").read_bytes()).hexdigest()
        )
        active = Coverage.current()
        if active is not None:
            child_source = str(source / "synapse_fleet/journal_lock.py")
            child_data = CoverageData(no_disk=True)
            try:
                child_data.loads(base64.b64decode(result["coverage"], validate=True))
                assert set(child_data.measured_files()) == {child_source}
                installed_module = sys.modules[StateDirectoryLock.__module__].__file__
                assert installed_module is not None
                measured_source = str(Path(installed_module).resolve())
                arcs = child_data.arcs(child_source)
                assert arcs is not None
                active.get_data().add_arcs({measured_source: arcs})
            finally:
                child_data.close(force=True)
    finally:
        try:
            cleanup = subprocess.run(
                ["docker", "rm", "--force", name],
                capture_output=True,
                text=True,
                timeout=HANG_GUARD_SECONDS,
            )
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
            process.communicate(timeout=HANG_GUARD_SECONDS)
        assert cleanup.returncode == 0 or "No such container" in cleanup.stderr, cleanup.stderr
