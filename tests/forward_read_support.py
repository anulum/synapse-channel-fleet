# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual retained-file races and public reader refusals
"""Qualify public counter snapshots under real file mutations and syscall errors."""

from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from types import FrameType, ModuleType
from typing import cast

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet import claim_forward_status
from synapse_fleet.claim_forward_status import (
    FORWARD_STATUS_NAME,
    MAX_FORWARD_STATUS_BYTES,
    ForwardStatusError,
    read_forward_status,
)


def counter_read_refusal(state: Path, phase: str) -> dict[str, object]:
    """Supervise a public snapshot while retaining the original counter generation.

    Parameters
    ----------
    state : Path
        Existing owned disposable state with a readable cumulative counter document.
    phase : str
        Growth, metadata change, metadata error or read error on the actual descriptor.

    Returns
    -------
    dict[str, object]
        Actual mutation or syscall error, bounded public refusal and restoration proof.
    """
    result = subprocess.run(
        [sys.executable, str(Path(__file__)), str(state), phase],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    receipts = os.environ.get("FLEET_FORWARD_RECEIPT_DIR")
    if receipts is not None:
        identity = hashlib.sha256(os.fsencode(state)).hexdigest()[:16]
        with (Path(receipts) / f"read-{phase}-{identity}.json").open("x") as stream:
            json.dump(
                {"exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr},
                stream,
            )
    assert result.returncode == 0, result.stderr
    assert not result.stderr, result.stderr
    proof: dict[str, object] = json.loads(result.stdout)
    assert proof["bytes_restored"] is True
    assert not list(state.glob(".*.tmp"))
    if phase.endswith("error"):
        assert proof["kernel_errno"] == (errno.EBADF if os.name == "nt" else errno.EIO)
        assert proof["observed_syscall_failures"] == 1
    return proof


def _identity(metadata: os.stat_result) -> tuple[int, ...]:
    """Record actual custody fields without pretending race timestamps are unchanged."""
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_uid,
        metadata.st_mode,
        metadata.st_nlink,
    )


def stable_snapshot_metadata(metadata: os.stat_result) -> tuple[int, ...]:
    """Record custody and content fields that a snapshot read must preserve.

    Parameters
    ----------
    metadata : os.stat_result
        Actual metadata captured from the test-owned snapshot.

    Returns
    -------
    tuple[int, ...]
        Device, inode, UID/GID, mode, links, size and write/change timestamps.
        Access time is intentionally separate because actual reads may advance it.
    """
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _native_write_probe(status: Path, *, refused: bool) -> int:
    """Probe actual data-write sharing before and during a native public snapshot."""
    native: ModuleType = ctypes
    kernel = cast(ctypes.CDLL, native.WinDLL("kernel32", use_last_error=True))
    create = kernel.CreateFileW
    create.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    create.restype = ctypes.c_void_p
    close = kernel.CloseHandle
    close.argtypes = [ctypes.c_void_p]
    close.restype = ctypes.c_int32
    native.set_last_error(0)
    handle = create(str(status), 0x40000000, 7, None, 3, 0x00200000, None)
    error = int(native.get_last_error())
    if handle == ctypes.c_void_p(-1).value:
        assert refused and error == 32
    else:
        assert close(handle)
        assert not refused
    return error if refused else 0


def _worker(state: Path, phase: str) -> dict[str, object]:
    """Exercise one real read boundary while repairing only this fixture's held inode."""
    assert phase in {"growth", "metadata-change", "metadata-error", "read-error"}
    before = read_forward_status(state)
    assert before is not None
    status = state / FORWARD_STATUS_NAME
    access = os.O_RDONLY if os.name == "nt" else os.O_RDWR
    witness = os.open(status, access | getattr(os, "O_NOFOLLOW", 0))
    original = os.read(witness, MAX_FORWARD_STATUS_BYTES + 1)
    metadata = os.fstat(witness)
    source = Path(claim_forward_status.__file__).resolve()
    location = source.with_name("safe_input_files.py") if os.name == "nt" else source
    function = "_read_regular_file" if os.name == "nt" else "_read_from_directory"
    selected = os.read if phase == "read-error" else os.fstat
    target = -1
    observed = 0
    kernel_errno = 0
    mutated_size = metadata.st_size
    mutated_mtime = metadata.st_mtime_ns
    sharing_errno = 0
    baseline_write_admitted = False
    refusal: str | None = None
    if os.name == "nt" and phase == "growth":
        assert _native_write_probe(status, refused=False) == 0
        baseline_write_admitted = True

    def observe(frame: FrameType, event: str, argument: object) -> None:
        """Change real fixture state after metadata capture or observe an actual denial."""
        nonlocal target, observed, kernel_errno, mutated_size, mutated_mtime, sharing_errno
        if argument is not selected or frame.f_code.co_name != function:
            return
        if Path(frame.f_code.co_filename).resolve() != location:
            return
        descriptor = frame.f_locals.get("descriptor")
        if not isinstance(descriptor, int):
            return
        if target >= 0:
            if event == "c_exception" and descriptor == target:
                observed += 1
            return
        required = "c_call" if phase.endswith("error") else "c_return"
        if event != required:
            return
        target = descriptor
        assert target != witness and _identity(os.fstat(target)) == _identity(metadata)
        if phase == "growth":
            if os.name == "nt":
                sharing_errno = _native_write_probe(status, refused=True)
            else:
                os.lseek(witness, 0, os.SEEK_SET)
                assert (
                    os.write(witness, b"x" * (MAX_FORWARD_STATUS_BYTES + 1))
                    == MAX_FORWARD_STATUS_BYTES + 1
                )
                os.fsync(witness)
            mutated_size = os.fstat(witness).st_size
            assert mutated_size == (
                metadata.st_size if os.name == "nt" else MAX_FORWARD_STATUS_BYTES + 1
            )
        elif phase == "metadata-change":
            os.utime(status, ns=(metadata.st_atime_ns, metadata.st_mtime_ns + 1_000_000_000))
            mutated_mtime = os.fstat(witness).st_mtime_ns
            assert mutated_mtime != metadata.st_mtime_ns
        else:
            if os.name == "nt":
                os.close(target)
            else:
                from forward_kernel_support import _install_failure

                if selected is os.fstat:
                    _install_failure(target, descriptor_syscall=b"fstat")
                    _install_failure(target, descriptor_syscall=b"newfstatat")
                else:
                    _install_failure(target, descriptor_syscall=b"read")
            try:
                if selected is os.fstat:
                    os.fstat(target)
                else:
                    os.read(target, 1)
            except OSError as error:
                kernel_errno = error.errno or 0
            else:
                raise AssertionError("the actual descriptor syscall was not refused")

    try:
        sys.setprofile(observe)
        try:
            try:
                snapshot = read_forward_status(state)
            except ForwardStatusError as error:
                refusal = str(error)
            else:
                assert os.name == "nt" and phase == "growth" and sharing_errno == 32
                assert snapshot == before
                refusal = None
        finally:
            sys.setprofile(None)
        assert target >= 0
        try:
            if os.name == "nt":
                os.fstat(target)
            else:
                os.readlink(f"/proc/self/fd/{target}")
        except OSError as error:
            assert error.errno == (errno.EBADF if os.name == "nt" else errno.ENOENT)
            descriptor_closed = True
        else:
            raise AssertionError("reader retained its descriptor after refusal")
        # Held witness avoids reopening a kernel-denied descriptor number in this worker.
        after = os.fstat(witness)
        assert _identity(after) == _identity(metadata)
        os.lseek(witness, 0, os.SEEK_SET)
        current = os.read(witness, MAX_FORWARD_STATUS_BYTES + 1)
        if phase.endswith("error"):
            assert current == original and after == metadata
        if phase == "growth" and os.name != "nt":
            os.lseek(witness, 0, os.SEEK_SET)
            assert os.write(witness, original) == len(original)
            os.ftruncate(witness, len(original))
            os.fsync(witness)
        os.utime(status, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))
        os.lseek(witness, 0, os.SEEK_SET)
        assert os.read(witness, MAX_FORWARD_STATUS_BYTES + 1) == original
        return {
            "pid": os.getpid(),
            "parent_pid": os.getppid(),
            "phase": phase,
            "os_name": os.name,
            "kernel_errno": kernel_errno,
            "observed_syscall_failures": observed,
            "refusal": refusal,
            "mutated_size": mutated_size,
            "mutated_mtime_ns": mutated_mtime,
            "original_size": metadata.st_size,
            "original_mtime_ns": metadata.st_mtime_ns,
            "descriptor_closed": descriptor_closed,
            "custody_identity_preserved": True,
            "bytes_restored": True,
            "original_status": before,
            "native_write_sharing_errno": sharing_errno,
            "native_baseline_write_admitted": baseline_write_admitted,
        }
    finally:
        os.close(witness)


if __name__ == "__main__":
    print(json.dumps(_worker(Path(sys.argv[1]), sys.argv[2])))
