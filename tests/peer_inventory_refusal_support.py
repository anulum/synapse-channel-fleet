# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real peer inventory kernel enumeration refusal
"""Exercise public inventories under real syscall or owned scan-handle failures."""

from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from types import FrameType

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.journal_filesystem import names_at
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal


def _deny_linux_directory_scan() -> None:
    """Install an actual getdents64 EIO policy only in this disposable worker."""
    native = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    native.seccomp_init.argtypes = [ctypes.c_uint32]
    native.seccomp_init.restype = ctypes.c_void_p
    native.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    native.seccomp_syscall_resolve_name.restype = ctypes.c_int
    native.seccomp_rule_add_array.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.c_void_p,
    ]
    native.seccomp_rule_add_array.restype = ctypes.c_int
    native.seccomp_load.argtypes = [ctypes.c_void_p]
    native.seccomp_load.restype = ctypes.c_int
    native.seccomp_release.argtypes = [ctypes.c_void_p]
    native.seccomp_release.restype = None
    context = native.seccomp_init(0x7FFF0000)
    assert context
    try:
        syscall = native.seccomp_syscall_resolve_name(b"getdents64")
        assert syscall >= 0
        assert native.seccomp_rule_add_array(context, 0x00050000 | errno.EIO, syscall, 0, None) == 0
        assert native.seccomp_load(context) == 0
    finally:
        native.seccomp_release(context)


def run_inventory_scan_refusal(state: Path, surface: str) -> dict[str, object]:
    """Wait for an isolated public scan refusal and retain the complete worker outcome.

    Parameters
    ----------
    state : Path
        Existing owner-private journal fixture prepared through the public writer.
    surface : str
        Journal, cursor or segment-root inventory selected for actual denial.

    Returns
    -------
    dict[str, object]
        Actual kernel errno, public refusal and closed-descriptor evidence.
    """
    argv = [sys.executable, str(Path(__file__).resolve()), str(state), surface]
    child = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=os.name == "posix",
    )
    try:
        stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
    finally:
        if child.poll() is None:
            if os.name == "posix":
                os.killpg(child.pid, signal.SIGKILL)
            else:
                subprocess.run(
                    ["taskkill.exe", "/PID", str(child.pid), "/T", "/F"],
                    capture_output=True,
                    check=False,
                    timeout=HANG_GUARD_SECONDS,
                )
            child.wait(timeout=HANG_GUARD_SECONDS)
    result = {
        "kind": "inventory_refusal",
        "owned_pid": child.pid,
        "argv": argv,
        "exit_code": child.returncode,
        "stdout": stdout,
        "stderr": stderr,
    }
    directory = os.environ.get("FLEET_INVENTORY_RECEIPT_DIR")
    if directory is not None:
        identity = hashlib.sha256(os.fsencode(state)).hexdigest()[:16]
        with (Path(directory) / f"scan-worker-{surface}-{identity}.json").open("x") as record:
            json.dump(result, record)
    assert child.returncode == 0, result
    assert "Traceback" not in stderr and "Exception ignored" not in stderr, result
    proof: dict[str, object] = json.loads(stdout)
    assert proof["surface"] == surface
    assert proof["released_descriptors"] == 4 and proof["closed_errno"] == errno.EBADF
    return proof


def main() -> None:
    """Fail the actual selected scan after validation and verify public refusal and cleanup."""
    state = Path(sys.argv[1])
    surface = sys.argv[2]
    targets = {
        "journal": (state / "journal", "peer-journal directory"),
        "cursor": (state / "cursor", "peer-cursor directory"),
        "segments": (state / "journal/segments", "journal segment root"),
    }
    target, label = targets[surface]
    metadata = target.stat()
    journal = PeerJournal(state, create=False)
    assert journal.peers() == ["hub-b"]
    expected_errno = errno.EBADF if os.name == "nt" else errno.EIO
    if os.name != "nt" and not sys.platform.startswith("linux"):
        raise RuntimeError("this kernel fixture requires actual Linux or Windows")
    observed: list[int] = []
    descriptors: list[int] = []
    selected_parent: int | None = None
    invalidated_view: int | None = None
    previous = sys.getprofile()
    assert previous is None

    def profile(frame: FrameType, event: str, argument: object) -> None:
        """Observe public custody and fail only the selected, genuinely opened scan."""
        nonlocal selected_parent, invalidated_view
        if (
            event == "return"
            and frame.f_globals.get("__name__") == "synapse_fleet.journal_atomic"
            and frame.f_code.co_name
            in {"open_owner_directory_nofollow", "open_owner_subdirectory_nofollow"}
            and isinstance(argument, int)
        ):
            descriptors.append(argument)
        if (
            os.name == "nt"
            and selected_parent is not None
            and event == "return"
            and frame.f_globals.get("__name__") == "synapse_fleet.nt_file_api"
            and frame.f_code.co_name == "reopen_directory"
            and isinstance(argument, int)
        ):
            view = os.fstat(argument)
            assert (view.st_dev, view.st_ino) == (metadata.st_dev, metadata.st_ino)
            assert argument not in descriptors
            sys.setprofile(None)
            os.close(argument)
            invalidated_view = argument
            try:
                os.fstat(argument)
            except OSError as exc:
                assert exc.errno == errno.EBADF
                observed.append(exc.errno)
            else:
                raise AssertionError("owned scan view remained open after actual close")
            return
        if (
            event == "call"
            and frame.f_globals.get("__name__") == "synapse_fleet.journal_filesystem"
            and frame.f_code.co_name == "names_at"
        ):
            descriptor = frame.f_locals["directory"]
            assert isinstance(descriptor, int)
            actual = os.fstat(descriptor)
            if (actual.st_dev, actual.st_ino) != (metadata.st_dev, metadata.st_ino):
                return
            if os.name == "nt":
                selected_parent = descriptor
                return
            sys.setprofile(None)
            _deny_linux_directory_scan()
            try:
                list(names_at(descriptor))
            except OSError as exc:
                assert exc.errno == expected_errno
                observed.append(exc.errno)
            else:
                raise AssertionError("actual directory scan was not denied")

    sys.setprofile(profile)
    try:
        try:
            journal.peers()
        except JournalIntegrityError as exc:
            refusal = str(exc)
            assert refusal == label + " is unreadable"
        else:
            raise AssertionError("kernel-denied public inventory was accepted")
    finally:
        sys.setprofile(previous)
    assert observed == [expected_errno]
    assert len(descriptors) == len(set(descriptors)) == 4
    for descriptor in descriptors:
        try:
            os.fstat(descriptor)
        except OSError as exc:
            assert exc.errno == errno.EBADF
        else:
            raise AssertionError("public inventory leaked its held directory")
    print(
        json.dumps(
            {
                "surface": surface,
                "refusal": refusal,
                "kernel_errno": observed[0],
                "released_descriptors": len(descriptors),
                "closed_errno": errno.EBADF,
                "pid": os.getpid(),
                "parent_pid": os.getppid(),
                "platform": os.name,
                "invalidated_scan_view": invalidated_view,
                "acl_changed": False,
            }
        )
    )


if __name__ == "__main__":
    main()
