# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — journal directory capability refusal contract
"""Exercise kernel directory-custody refusal and real concurrent publication."""

import json
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from hang_guard import HANG_GUARD_SECONDS
from journal_kernel_support import kernel_refusal
from synapse_fleet import journal_atomic


@pytest.mark.parametrize("operation", ["ensure", "open"])
def test_missing_directory_custody_fails_before_filesystem_access(
    tmp_path: Path, operation: str
) -> None:
    """A kernel-denied secure directory open refuses before accessing the requested namespace."""
    parent = tmp_path / "state"
    journal_atomic.ensure_owner_directory(parent, label="parent directory")
    journal_atomic.atomic_replace_bytes(parent / "sentinel", b"protected", label="sentinel")
    target = parent / "journal"
    outcome = kernel_refusal(target, "secure-" + operation)
    message = (
        "cannot prepare peer-journal directory"
        if operation == "ensure"
        else "cannot open peer-journal directory"
    )
    assert outcome["refusal"] == message
    assert not target.exists()
    assert (parent / "sentinel").read_bytes() == b"protected"
    assert sorted(p.name for p in parent.iterdir()) == ["sentinel"]
    journal_atomic.ensure_owner_directory(target, label="peer-journal directory")
    descriptor = journal_atomic.open_owner_directory_nofollow(
        target, label="peer-journal directory"
    )
    assert descriptor is not None
    os.close(descriptor)


@pytest.mark.parametrize("publication", ["directory", "symlink", "file"])
def test_real_concurrent_directory_publication_is_verified_before_traversal(
    tmp_path: Path, publication: str
) -> None:
    """Pause the real mkdir after a missing open, then publish a competing leaf."""
    state = tmp_path / "state"
    target = tmp_path / "target"
    target.mkdir(mode=0o755)
    target.chmod(0o755)
    sentinel = target / "sentinel"
    sentinel.write_bytes(b"redirect target must remain untouched")
    trace = tmp_path / "creation.trace"
    worker = """
import json, os, sys
from pathlib import Path
from synapse_fleet.journal_atomic import ensure_owner_directory
from synapse_fleet.journal_codec import JournalIntegrityError
print(json.dumps({'pid': os.getpid(), 'parent_pid': os.getppid()}), flush=True)
try:
    ensure_owner_directory(Path(sys.argv[1]) / 'child', label='owned concurrent directory')
except JournalIntegrityError:
    assert sys.argv[2] != 'directory'
    print('refused', flush=True)
else:
    assert sys.argv[2] == 'directory'
    print('prepared', flush=True)
"""
    child = subprocess.Popen(
        [
            "strace",
            "-qq",
            "-o",
            str(trace),
            "-e",
            "trace=openat,mkdirat",
            "-e",
            "inject=mkdirat:delay_enter=3s:when=1",
            sys.executable,
            "-c",
            worker,
            str(state),
            publication,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        assert child.stdout is not None
        ready = json.loads(child.stdout.readline())
        assert child.pid in {ready["pid"], ready["parent_pid"]}
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while True:
            calls = trace.read_text() if trace.exists() else ""
            if any('"state"' in line and "ENOENT" in line for line in calls.splitlines()):
                break
            assert child.poll() is None, "creator exited before its missing-directory open"
            assert time.monotonic() < deadline, "creator did not reach the missing directory"
            time.sleep(0.005)
        if publication == "directory":
            journal_atomic.ensure_owner_directory(state, label="competing owned directory")
        elif publication == "symlink":
            state.symlink_to(target, target_is_directory=True)
        else:
            state.write_bytes(b"competing file must remain untouched")
        stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
        assert child.returncode == 0, stderr
        assert stderr == ""
        assert stdout.strip() == ("prepared" if publication == "directory" else "refused")
        assert any(
            line.startswith("mkdirat(")
            and '"state"' in line
            and "EEXIST" in line
            and "DELAYED" in line
            for line in trace.read_text().splitlines()
        )
        if publication == "directory":
            assert stat.S_IMODE(state.stat().st_mode) == 0o700
            assert stat.S_IMODE((state / "child").stat().st_mode) == 0o700
            descriptor = journal_atomic.open_owner_directory_nofollow(
                state / "child", label="concurrently prepared owned directory"
            )
            assert descriptor is not None
            os.close(descriptor)
        elif publication == "file":
            assert state.read_bytes() == b"competing file must remain untouched"
        else:
            assert state.is_symlink()
        assert sentinel.read_bytes() == b"redirect target must remain untouched"
        assert stat.S_IMODE(target.stat().st_mode) == 0o755
        assert sorted(p.name for p in target.iterdir()) == ["sentinel"]
    finally:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
        child.communicate(timeout=HANG_GUARD_SECONDS)


def test_child_moved_after_creation_is_refused_before_return(tmp_path: Path) -> None:
    """Move the new directory while the kernel delays return from a successful mkdirat."""
    parent = tmp_path / "state"
    journal_atomic.ensure_owner_directory(parent, label="state")
    path = parent / "child"
    moved = parent / "moved"
    trace = tmp_path / "child.trace"
    worker = """
import os, sys
from pathlib import Path
from synapse_fleet.journal_atomic import ensure_owner_subdirectory
from synapse_fleet.journal_directories import require_owner_directory
from synapse_fleet.journal_codec import JournalIntegrityError

parent = require_owner_directory(Path(sys.argv[1]), label="state")
try:
    os.close(ensure_owner_subdirectory(parent, "child", label="journal child"))
except JournalIntegrityError as exc:
    print(str(exc))
else:
    raise AssertionError("missing child accepted")
finally:
    os.close(parent)
"""
    child = subprocess.Popen(
        [
            "strace",
            "-qq",
            "-o",
            str(trace),
            "-P",
            str(parent),
            "-e",
            "trace=mkdirat",
            "-e",
            "inject=mkdirat:delay_exit=5s:when=1",
            sys.executable,
            "-c",
            worker,
            str(parent),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while not path.is_dir():
            if child.poll() is not None:
                stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
                pytest.fail(f"creator exited before creating the child: {stdout} {stderr}")
            assert time.monotonic() < deadline, "creator did not create the child"
            time.sleep(0.005)
        path.rename(moved)
        stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
        assert child.returncode == 0, stderr
        assert stdout.strip() == "cannot open journal child: path is missing"
        assert "DELAYED" in trace.read_text()
    finally:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
        child.communicate(timeout=HANG_GUARD_SECONDS)
    assert not path.exists() and not list(moved.iterdir())
    descriptor = journal_atomic.open_owner_directory_nofollow(parent, label="state")
    assert descriptor is not None
    try:
        recovered = journal_atomic.ensure_owner_subdirectory(
            descriptor, "child", label="journal child"
        )
        try:
            assert os.path.samestat(os.fstat(recovered), path.stat())
            assert not path.samefile(moved)
        finally:
            os.close(recovered)
    finally:
        os.close(descriptor)
