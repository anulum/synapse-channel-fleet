# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — bounded public writer-root shutdown workflows
"""Qualify writer shutdown and real borrowed-descriptor errors in an owned process."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from hang_guard import HANG_GUARD_SECONDS
from journal_test_support import event
from synapse_fleet import journal_lock
from synapse_fleet.journal_lock import JournalLockError
from synapse_fleet.peer_journal import PeerJournal


def qualify_writer_shutdown(state: Path, profile: str) -> dict[str, object]:
    """Join a bounded public shutdown workflow without risking an unbounded test hang.

    Parameters
    ----------
    state : Path
        Existing private journal containing exactly one durable event.
    profile : str
        ``borrow-drain`` or ``closed-borrow`` kernel workflow.

    Returns
    -------
    dict[str, object]
        Actual child identity, public recovery and kernel/closing observations.
    """
    assert profile in {"borrow-drain", "closed-borrow"}
    child = subprocess.Popen(
        [sys.executable, "-u", str(Path(__file__).resolve()), str(state), profile],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=os.name == "posix",
    )
    timed_out = False
    try:
        stdout, stderr = child.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        timed_out = True
        if os.name == "nt":
            subprocess.run(
                ["taskkill.exe", "/PID", str(child.pid), "/T", "/F"],
                capture_output=True,
                check=True,
                timeout=HANG_GUARD_SECONDS,
            )
        else:
            os.killpg(child.pid, signal.SIGKILL)
        stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
    record = {
        "argv": child.args,
        "owned_pid": child.pid,
        "joined": child.poll() is not None,
        "timed_out": timed_out,
        "exit_code": child.returncode,
        "stdout": stdout,
        "stderr": stderr,
    }
    with (state.parent / (profile + ".child.json")).open("x", encoding="utf-8") as handle:
        json.dump(record, handle)
    assert not timed_out and child.returncode == 0, record
    assert "Traceback" not in stderr, stderr
    result: dict[str, object] = json.loads(stdout)
    assert result["public_recovery"] is True
    return result


def _drain_borrow(journal: PeerJournal) -> dict[str, object]:
    """Observe closing refusal while a real operation retains its borrowed root."""
    borrowed = threading.Event()
    release = threading.Event()
    finished = threading.Event()
    errors: list[BaseException] = []
    proof: dict[str, object] = {}
    writer = journal.writer_lock("owned-drain")
    writer.__enter__()

    def reader() -> None:
        """Hold a real public writer-root operation until the coordinator releases it."""
        try:
            with journal.writer_root() as descriptor:
                metadata = os.fstat(descriptor)
                assert (metadata.st_dev, metadata.st_ino) == writer.root_identity
                borrowed.set()
                assert release.wait(HANG_GUARD_SECONDS), "owned reader release timed out"
            try:
                os.fstat(descriptor)
            except OSError as error:
                assert error.errno == errno.EBADF
                proof["borrowed_descriptor_released"] = True
            else:
                raise AssertionError("borrowed descriptor survived scope exit")
        except BaseException as error:
            errors.append(error)

    def closer() -> None:
        """Run actual public context exit and expose its terminal state."""
        try:
            writer.__exit__(None, None, None)
        except BaseException as error:
            errors.append(error)
        finally:
            finished.set()

    reader_thread = threading.Thread(target=reader, daemon=True)
    closer_thread = threading.Thread(target=closer, daemon=True)
    reader_thread.start()
    try:
        assert borrowed.wait(HANG_GUARD_SECONDS), errors
        closer_thread.start()
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while True:
            assert time.monotonic() < deadline, "writer did not enter closing state"
            try:
                journal.check_writer_attached()
            except JournalLockError as error:
                assert str(error) == "state-directory writer lease is closing"
                break
            time.sleep(0.001)
        assert closer_thread.is_alive() and not finished.is_set()
        try:
            with journal.writer_root():
                raise AssertionError("closing lease admitted another operation")
        except JournalLockError as error:
            assert str(error) == "state-directory writer lease is closing"
        try:
            with PeerJournal(journal.state_dir).writer_lock("owned-competitor"):
                raise AssertionError("draining lease released writer exclusion early")
        except JournalLockError:
            proof["competing_writer_refused_while_draining"] = True
        proof["new_operation_refused_while_draining"] = True
    finally:
        release.set()
        reader_thread.join(timeout=HANG_GUARD_SECONDS)
        if closer_thread.ident is not None:
            closer_thread.join(timeout=HANG_GUARD_SECONDS)
        else:
            writer.__exit__(None, None, None)
    assert not reader_thread.is_alive() and not closer_thread.is_alive() and not errors, errors
    assert finished.is_set()
    proof["writer_exit_completed"] = True
    return proof


def _closed_borrow(journal: PeerJournal) -> dict[str, object]:
    """Report actual EBADF while still releasing the writer's operation accounting."""
    with journal.writer_lock("owned-close-error"):
        try:
            with journal.writer_root() as descriptor:
                os.close(descriptor)
        except OSError as error:
            assert error.errno == errno.EBADF
            kernel_errno = error.errno
        else:
            raise AssertionError("kernel close error was not propagated")
    return {"kernel_errno": kernel_errno, "writer_exit_completed": True}


def _worker(state: Path, profile: str) -> dict[str, object]:
    """Run one genuine public failure/drain profile and append after lease recovery."""
    journal = PeerJournal(state)
    assert journal.read_events("hub-b") == [event(1)]
    source = Path(journal_lock.__file__).resolve()
    before = hashlib.sha256(source.read_bytes()).hexdigest()
    result = _drain_borrow(journal) if profile == "borrow-drain" else _closed_borrow(journal)
    assert journal.read_events("hub-b") == [event(1)]
    with journal.writer_lock("owned-recovered"):
        assert journal.append_events("hub-b", [event(2)]) == 2
    assert journal.read_events("hub-b") == [event(1), event(2)]
    assert hashlib.sha256(source.read_bytes()).hexdigest() == before
    return {
        **result,
        "pid": os.getpid(),
        "parent_pid": os.getppid(),
        "profile": profile,
        "source_sha256": before,
        "public_recovery": True,
        "existing_event_preserved": True,
    }


if __name__ == "__main__":
    print(json.dumps(_worker(Path(sys.argv[1]), sys.argv[2])))
