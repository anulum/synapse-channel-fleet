# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — public counter snapshot and native reader exclusion tests
"""Exercise public counter readers and writers on their actual host kernel."""

from __future__ import annotations

import ctypes
import json
import os
import stat
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.claim_forward_status import (
    FORWARD_STATUS_NAME,
    MAX_FORWARD_COUNTER,
    ForwardStatusError,
    read_forward_status,
    record_forward_metrics,
)
from synapse_fleet.claim_forward_status_windows import (
    NativeStatusCommitAmbiguousError,
    acquire_status_lock,
    open_status_lock,
    release_status_lock,
    replace_status_bytes,
)
from synapse_fleet.journal_atomic import (
    durable_rename,
    ensure_owner_directory,
    open_owner_directory_nofollow,
)
from synapse_fleet.nt_file_ops import open_leaf_at

_KEYS = ("forwarded", "granted", "denied", "failed", "retries", "deduplicated")
_ZERO = dict.fromkeys(_KEYS, 0)


@pytest.mark.parametrize("phase", ["growth", "metadata-change", "metadata-error", "read-error"])
def test_public_snapshot_bounds_actual_mutation_or_syscall_error_and_recovers(
    tmp_path: Path, phase: str
) -> None:
    """A retained snapshot preserves counters under actual mutations or syscall faults.

    Parameters
    ----------
    tmp_path : Path
        Fresh parent for an owned directory prepared through the public writer.
    phase : str
        Real growth, timestamp change or descriptor syscall error during a snapshot.
    """
    from forward_read_support import counter_read_refusal

    state = tmp_path / "counter-read-custody"
    expected = record_forward_metrics(state, {**_ZERO, "forwarded": 3}, clock=lambda: 1.0)
    proof = counter_read_refusal(state, phase)
    assert proof["original_status"] == expected
    assert proof["descriptor_closed"] is True
    assert proof["custody_identity_preserved"] is True
    if os.name == "nt" and phase == "growth":
        assert proof["native_baseline_write_admitted"] is True
        assert proof["native_write_sharing_errno"] == 32
        assert proof["mutated_size"] == proof["original_size"]
        assert proof["refusal"] is None
    elif os.name == "nt":
        assert proof["refusal"] == "native claim-forward status snapshot is unavailable"
    elif phase == "growth":
        assert "exceeds" in str(proof["refusal"])
    elif phase == "metadata-change":
        assert "changed while it was being read" in str(proof["refusal"])
    else:
        assert proof["refusal"] == "claim-forward status is unreadable"
    assert read_forward_status(state) == expected
    recovered = record_forward_metrics(state, {**_ZERO, "forwarded": 1}, clock=lambda: 2.0)
    assert recovered["counters"]["forwarded"] == 4


@pytest.mark.parametrize(
    "phase",
    [
        "lock-read",
        "lock-write",
        "directory-read",
        "directory-write",
        "status-read",
        "lock-overflow",
    ],
)
def test_public_close_failures_preserve_counters_and_report_actual_commit_boundary(
    tmp_path: Path, phase: str
) -> None:
    """Actual kernel close errors remain bounded, typed and recoverable.

    Parameters
    ----------
    tmp_path : Path
        Fresh owned counter state, independent of live Fleet state.
    phase : str
        Actual descriptor and read or write boundary exercised in a finite child.
    """
    from forward_close_support import counter_close_refusal

    state = tmp_path / "counter-close-custody"
    initial = MAX_FORWARD_COUNTER if phase == "lock-overflow" else 1
    expected = record_forward_metrics(state, {**_ZERO, "forwarded": initial}, clock=lambda: 1.0)
    proof = counter_close_refusal(state, phase)
    written = phase.endswith("write")
    assert proof["error_type"] == (
        "ForwardStatusCommitAmbiguousError" if written else "ForwardStatusError"
    )
    assert ("status may already be committed" in str(proof["refusal"])) is written
    assert read_forward_status(state) == proof["visible_status"]
    if not written:
        assert proof["visible_status"] == expected
        assert proof["read_bytes_and_metadata_preserved"] is True
    increment = 0 if phase == "lock-overflow" else 1
    recovered = record_forward_metrics(state, {**_ZERO, "forwarded": increment}, clock=lambda: 3.0)
    assert recovered["counters"]["forwarded"] == initial + int(written) + increment


_WORKER = """
import json
import os
import sys
import time
from pathlib import Path
from synapse_fleet.claim_forward_status import read_forward_status, record_forward_metrics

state, barrier, role = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
initial_count = int(sys.argv[4])
print(json.dumps({'pid': os.getpid(), 'parent_pid': os.getppid()}), flush=True)
deadline = time.monotonic() + 10
while not barrier.exists():
    if time.monotonic() > deadline:
        raise RuntimeError('counter worker start deadline')
    time.sleep(0.005)
previous = 0
count = 50 if role == 'writer' else 300
delta = dict.fromkeys(['forwarded', 'granted', 'denied', 'failed', 'retries', 'deduplicated'], 0)
delta['forwarded'] = 1
for _ in range(count):
    if role == 'writer':
        document = record_forward_metrics(state, delta)
    else:
        document = read_forward_status(state)
    if document is None:
        assert role == 'reader' and initial_count == 0 and previous == 0
        continue
    current = document['counters']['forwarded']
    assert 1 <= current <= 100 + initial_count and current >= previous
    previous = current
print(json.dumps({'role': role, 'completed': count}), flush=True)
"""


@pytest.mark.parametrize("object_kind", ["hardlink", "directory"])
def test_public_counter_refuses_unsafe_status_objects_without_resetting_counters(
    tmp_path: Path, object_kind: str
) -> None:
    """Both counter readers and writers preserve refused objects and recover explicitly.

    Parameters
    ----------
    tmp_path : Path
        Fresh state owned by this test, with a durable counter generation.
    object_kind : str
        Actual multiply linked regular status or directory at the status leaf.
    """
    state = tmp_path / "counter-object-custody"
    expected = record_forward_metrics(state, {**_ZERO, "forwarded": 3}, clock=lambda: 1.0)
    status = state / FORWARD_STATUS_NAME
    backup = state / "PRIVATE_COUNTER_BACKUP"
    original = status.read_bytes()
    durable_rename(status, backup, label="counter backup")
    if object_kind == "hardlink":
        os.link(backup, status)
        assert status.stat().st_nlink == backup.stat().st_nlink == 2
    else:
        ensure_owner_directory(status, label="nonregular status fixture")
    metadata = status.stat()
    try:
        with pytest.raises(ForwardStatusError) as reader_refusal:
            read_forward_status(state)
        with pytest.raises(ForwardStatusError) as writer_refusal:
            record_forward_metrics(state, {**_ZERO, "forwarded": 1}, clock=lambda: 2.0)
        if os.name == "nt":
            assert (
                str(reader_refusal.value) == "native claim-forward status snapshot is unavailable"
            )
            assert str(writer_refusal.value) == "native claim-forward status is unreadable"
        else:
            expected_refusal = (
                "claim-forward status must have exactly one link, found 2"
                if object_kind == "hardlink"
                else "claim-forward status must be a regular file"
            )
            assert str(reader_refusal.value) == str(writer_refusal.value) == expected_refusal
        for refusal in (reader_refusal.value, writer_refusal.value):
            assert "PRIVATE_COUNTER_BACKUP" not in str(refusal)
            assert "WinError" not in str(refusal)
        after = status.stat()
        assert (after.st_dev, after.st_ino, after.st_mode, after.st_nlink, after.st_size) == (
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_mode,
            metadata.st_nlink,
            metadata.st_size,
        )
        assert backup.read_bytes() == original
        assert sorted(path.name for path in state.iterdir()) == [
            ".claim-forward-status.lock",
            "PRIVATE_COUNTER_BACKUP",
            FORWARD_STATUS_NAME,
        ]
        if object_kind == "hardlink":
            assert status.read_bytes() == original
        else:
            assert list(status.iterdir()) == []
    finally:
        if object_kind == "hardlink":
            status.unlink()
        else:
            status.rmdir()
        durable_rename(backup, status, label="counter restoration")
    assert read_forward_status(state) == expected
    recovered = record_forward_metrics(state, {**_ZERO, "forwarded": 2}, clock=lambda: 3.0)
    assert recovered["counters"]["forwarded"] == 5
    assert read_forward_status(state) == recovered
    assert sorted(path.name for path in state.iterdir()) == [
        ".claim-forward-status.lock",
        FORWARD_STATUS_NAME,
    ]


@pytest.mark.parametrize("object_kind", ["hardlink", "nonregular"])
def test_public_counter_refuses_unsafe_lock_objects_and_preserves_status(
    tmp_path: Path, object_kind: str
) -> None:
    """Refuse an actual aliased or nonregular lock without losing durable counters.

    Parameters
    ----------
    tmp_path : Path
        Disposable owner-controlled state with an existing counter generation.
    object_kind : str
        Actual hardlink, POSIX FIFO, or native directory at the lock leaf.
    """
    state = tmp_path / "counter-lock-custody"
    expected = record_forward_metrics(state, {**_ZERO, "forwarded": 3}, clock=lambda: 1.0)
    lock = state / ".claim-forward-status.lock"
    backup = state / "PRIVATE_LOCK_BACKUP"
    status = state / FORWARD_STATUS_NAME
    original_status = status.read_bytes()
    original_lock = lock.read_bytes()
    durable_rename(lock, backup, label="counter lock backup")
    if object_kind == "hardlink":
        os.link(backup, lock)
        assert lock.stat().st_nlink == backup.stat().st_nlink == 2
    elif os.name == "nt":
        ensure_owner_directory(lock, label="nonregular lock fixture")
    else:
        os.mkfifo(lock, mode=0o600)
        assert stat.S_ISFIFO(lock.stat().st_mode)
    before = lock.stat()
    try:
        with pytest.raises(ForwardStatusError) as reader_refusal:
            read_forward_status(state)
        with pytest.raises(ForwardStatusError) as writer_refusal:
            record_forward_metrics(state, {**_ZERO, "forwarded": 1}, clock=lambda: 2.0)
        if os.name == "nt":
            assert (
                str(reader_refusal.value) == "native claim-forward status snapshot is unavailable"
            )
            assert str(writer_refusal.value) == "claim-forward status directory is unavailable"
        else:
            message = (
                "claim-forward status lock must have one link"
                if object_kind == "hardlink"
                else "claim-forward status lock must be a regular file"
            )
            assert str(reader_refusal.value) == str(writer_refusal.value) == message
        after = lock.stat()
        assert (after.st_dev, after.st_ino, after.st_mode, after.st_nlink, after.st_size) == (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_nlink,
            before.st_size,
        )
        assert status.read_bytes() == original_status
        assert backup.read_bytes() == original_lock
        assert sorted(path.name for path in state.iterdir()) == [
            ".claim-forward-status.lock",
            "PRIVATE_LOCK_BACKUP",
            FORWARD_STATUS_NAME,
        ]
    finally:
        if object_kind == "nonregular" and os.name == "nt":
            lock.rmdir()
        else:
            lock.unlink()
        durable_rename(backup, lock, label="counter lock restoration")
    assert read_forward_status(state) == expected
    recovered = record_forward_metrics(state, {**_ZERO, "forwarded": 2}, clock=lambda: 3.0)
    assert recovered["counters"]["forwarded"] == 5
    assert read_forward_status(state) == recovered


def _create_unprepared_counter_directory(path: Path) -> None:
    """Create actual birth-protected NT state before its case flag is configured."""
    if os.name != "nt":
        path.mkdir(mode=0o700)
        return
    from synapse_fleet.journal_windows import open_directory
    from synapse_fleet.nt_file_api import native_file_api

    parent = open_directory(path.parent, owner_only=False)
    child = -1
    try:
        child = open_leaf_at(
            parent, path.name, kind="directory", access="write", disposition="create"
        )
        native_file_api().set_information(child, ctypes.c_uint32(0), 71)
        os.fsync(child)
    finally:
        if child >= 0:
            os.close(child)
        os.close(parent)


@pytest.mark.parametrize("finish_creation", [True, False] if os.name == "nt" else [True])
def test_public_snapshot_waits_for_a_creator_without_preparing_its_directory(
    tmp_path: Path, finish_creation: bool
) -> None:
    """A real interrupted birth either completes under its creator or remains refused."""
    state = tmp_path / "unfinished-counter-birth"
    _create_unprepared_counter_directory(state)
    entered = threading.Event()

    def read_snapshot() -> object:
        """Read the ordinary public snapshot on an independent consumer thread."""
        entered.set()
        return read_forward_status(state)

    with ThreadPoolExecutor(max_workers=1) as readers:
        snapshot = readers.submit(read_snapshot)
        assert entered.wait(timeout=HANG_GUARD_SECONDS)
        if os.name == "nt":
            time.sleep(0.05)
            assert not snapshot.done()
        if finish_creation:
            expected = record_forward_metrics(state, {**_ZERO, "forwarded": 3})
            assert snapshot.result(timeout=HANG_GUARD_SECONDS) in (None, expected)
            assert read_forward_status(state) == expected
        else:
            with pytest.raises(ForwardStatusError):
                snapshot.result(timeout=3)
            assert list(state.iterdir()) == []
            recovered = record_forward_metrics(state, {**_ZERO, "forwarded": 3})
            assert read_forward_status(state) == recovered


def test_missing_public_snapshot_does_not_create_directory_or_lock(tmp_path: Path) -> None:
    """Read absent counters without creating directories or lock files on either platform."""
    state = tmp_path / "missing-counters"
    assert read_forward_status(state) is None
    assert not state.exists()
    assert list(tmp_path.iterdir()) == []


def test_public_snapshot_requires_existing_native_lock_without_recreating_it(
    tmp_path: Path,
) -> None:
    """Refuse an unlocked Windows snapshot while preserving its missing-lock evidence."""
    state = tmp_path / "counters"
    written = record_forward_metrics(state, {**_ZERO, "forwarded": 1})
    lock = state / ".claim-forward-status.lock"
    lock.unlink()
    if os.name == "nt":
        with pytest.raises(ForwardStatusError, match="native claim-forward status snapshot"):
            read_forward_status(state)
    else:
        assert read_forward_status(state) == written
    assert not lock.exists()


def test_public_counter_preserves_a_held_reader_and_recovers_after_sharing_refusal(
    tmp_path: Path,
) -> None:
    """Native delete-sharing refusal preserves counters and cleans its uncommitted leaf."""
    state = tmp_path / "held-counter-reader"
    expected = record_forward_metrics(state, {**_ZERO, "forwarded": 3})
    status = state / FORWARD_STATUS_NAME
    original = status.read_bytes()
    directory = open_owner_directory_nofollow(state, label="counter reader directory")
    assert directory is not None
    reader = -1
    try:
        reader = (
            open_leaf_at(directory, FORWARD_STATUS_NAME)
            if os.name == "nt"
            else os.open(FORWARD_STATUS_NAME, os.O_RDONLY, dir_fd=directory)
        )
        if os.name == "nt":
            with pytest.raises(ForwardStatusError):
                record_forward_metrics(state, {**_ZERO, "forwarded": 1})
            assert read_forward_status(state) == expected
            assert status.read_bytes() == original
        else:
            updated = record_forward_metrics(state, {**_ZERO, "forwarded": 1})
            assert updated["counters"]["forwarded"] == 4
        assert os.read(reader, len(original) + 1) == original
        assert sorted(path.name for path in state.iterdir()) == [
            ".claim-forward-status.lock",
            FORWARD_STATUS_NAME,
        ]
    finally:
        if reader >= 0:
            os.close(reader)
        os.close(directory)
    recovered = record_forward_metrics(state, {**_ZERO, "forwarded": 2})
    assert recovered["counters"]["forwarded"] == (5 if os.name == "nt" else 6)
    assert read_forward_status(state) == recovered


def test_native_counter_reports_visible_commit_when_a_read_only_parent_cannot_flush(
    tmp_path: Path,
) -> None:
    """Real parent access preserves the distinction between refusal and visible commit."""
    root = tmp_path / "counter-parent-access"
    ensure_owner_directory(root, label="counter access parent")
    state = root / "counters"
    original = record_forward_metrics(state, {**_ZERO, "forwarded": 3})
    status = state / FORWARD_STATUS_NAME
    before = status.read_bytes()
    proposed = {**original, "counters": {**original["counters"], "forwarded": 4}}
    encoded = json.dumps(proposed).encode("utf-8")
    parent = open_owner_directory_nofollow(root, label="counter parent access")
    assert parent is not None
    directory = -1
    lock = -1
    acquired = False
    try:
        directory = (
            open_leaf_at(parent, state.name, kind="directory")
            if os.name == "nt"
            else os.open(state.name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=parent)
        )
        if os.name == "nt":
            lock = open_status_lock(directory, ".claim-forward-status.lock", create=False)
            acquire_status_lock(lock)
            acquired = True
            with pytest.raises(NativeStatusCommitAmbiguousError):
                replace_status_bytes(directory, FORWARD_STATUS_NAME, encoded)
            assert status.read_bytes() == encoded
        else:
            with pytest.raises(OSError):
                replace_status_bytes(directory, FORWARD_STATUS_NAME, encoded)
            assert status.read_bytes() == before
        assert sorted(path.name for path in state.iterdir()) == [
            ".claim-forward-status.lock",
            FORWARD_STATUS_NAME,
        ]
    finally:
        try:
            if acquired:
                release_status_lock(lock)
        finally:
            for descriptor in (lock, directory, parent):
                if descriptor >= 0:
                    os.close(descriptor)
    assert read_forward_status(state) == (proposed if os.name == "nt" else original)
    recovered = record_forward_metrics(state, {**_ZERO, "forwarded": 2})
    assert recovered["counters"]["forwarded"] == (6 if os.name == "nt" else 5)
    assert read_forward_status(state) == recovered


@pytest.mark.parametrize("initialized", [False, True])
def test_public_counter_readers_do_not_interrupt_independent_writers(
    tmp_path: Path, initialized: bool
) -> None:
    """Join concurrent public readers and writers with every counter increment retained."""
    state = tmp_path / "counters"
    barrier = tmp_path / "start-counter-workers"
    if initialized:
        record_forward_metrics(state, {**_ZERO, "forwarded": 1})
    children: list[tuple[str, subprocess.Popen[str]]] = []
    try:
        for role in ("writer", "writer", "reader", "reader"):
            child = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    _WORKER,
                    str(state),
                    str(barrier),
                    role,
                    str(int(initialized)),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            children.append((role, child))
            assert child.stdout is not None
            ready = json.loads(child.stdout.readline())
            assert child.pid in {ready["pid"], ready["parent_pid"]}
        barrier.write_text("start", encoding="utf-8")
        for role, child in children:
            stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
            assert child.returncode == 0, stderr
            assert stderr == ""
            assert json.loads(stdout) == {
                "role": role,
                "completed": 50 if role == "writer" else 300,
            }
    finally:
        for _, child in children:
            if child.poll() is None:
                if os.name == "nt":
                    subprocess.run(
                        ["taskkill.exe", "/PID", str(child.pid), "/T", "/F"],
                        capture_output=True,
                        check=False,
                        timeout=HANG_GUARD_SECONDS,
                    )
                else:
                    child.kill()
                child.wait(timeout=HANG_GUARD_SECONDS)
            if child.stdout is not None:
                child.stdout.close()
            if child.stderr is not None:
                child.stderr.close()
    final = read_forward_status(state)
    assert final is not None
    assert final["counters"] == {**_ZERO, "forwarded": 100 + int(initialized)}
