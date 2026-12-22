# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real snapshot lock failure custody
"""Observe actual failed reader locks and preserve the previous counter generation."""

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

from forward_read_support import stable_snapshot_metadata
from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet import claim_forward_status
from synapse_fleet.claim_forward_status import (
    FORWARD_STATUS_NAME,
    ForwardStatusError,
    read_forward_status,
    record_forward_metrics,
)

_ZERO = dict.fromkeys(("forwarded", "granted", "denied", "failed", "retries", "deduplicated"), 0)


def counter_snapshot_lock_proof(state: Path) -> dict[str, object]:
    """Supervise an actual failed reader lock and recover outside its fault process.

    Parameters
    ----------
    state : Path
        Disposable owned counter state.

    Returns
    -------
    dict[str, object]
        Actual kernel lock failure, preserved document and successful recovery.
    """
    child = subprocess.run(
        [sys.executable, str(Path(__file__)), str(state)],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    receipts = os.environ.get("FLEET_FORWARD_RECEIPT_DIR")
    if receipts is not None:
        identity = hashlib.sha256(os.fsencode(state)).hexdigest()[:16]
        with (Path(receipts) / f"snapshot-lock-{identity}.json").open("x") as stream:
            json.dump(
                {"exit_code": child.returncode, "stdout": child.stdout, "stderr": child.stderr},
                stream,
            )
    assert child.returncode == 0, child.stderr
    assert not child.stderr, child.stderr
    proof: dict[str, object] = json.loads(child.stdout)
    assert read_forward_status(state) == proof["original_status"]
    proof["recovered"] = record_forward_metrics(state, {**_ZERO, "forwarded": 1}, clock=lambda: 3.0)
    return proof


def _worker(state: Path) -> dict[str, object]:
    """Invalidate native held custody or deny the real Linux reader-lock syscall."""
    original = record_forward_metrics(state, {**_ZERO, "forwarded": 3}, clock=lambda: 1.0)
    status = state / FORWARD_STATUS_NAME
    before, metadata = status.read_bytes(), status.stat()
    source = Path(claim_forward_status.__file__).resolve()
    native: ModuleType = ctypes
    target = -1
    observed = 0
    kernel_errno = 0
    if os.name != "nt":
        import fcntl

        from forward_kernel_support import _install_failure

        probe = os.open(state / ".claim-forward-status.lock", os.O_RDWR)
        try:
            _install_failure(None, lock_operation=fcntl.LOCK_SH)
            try:
                fcntl.flock(probe, fcntl.LOCK_SH)
            except OSError as error:
                kernel_errno = error.errno or 0
            else:
                raise AssertionError("kernel admitted denied reader lock")
        finally:
            os.close(probe)

    def observe(frame: FrameType, event: str, argument: object) -> None:
        """Retain actual LockFileEx results or flock exceptions from public reads."""
        nonlocal target, observed, kernel_errno
        location = Path(frame.f_code.co_filename).resolve()
        if os.name == "nt":
            caller = frame.f_back
            if caller is None or caller.f_code.co_name != "acquire_status_lock":
                return
            if Path(caller.f_code.co_filename).resolve() != source.with_name(
                "claim_forward_status_windows.py"
            ):
                return
            if location != source.with_name("nt_file_api.py") or event != "return":
                return
            if frame.f_code.co_name == "handle" and target < 0:
                descriptor = frame.f_locals.get("descriptor")
                assert isinstance(descriptor, int)
                target = descriptor
                os.close(target)
                try:
                    os.fstat(target)
                except OSError as error:
                    assert error.errno == errno.EBADF
                else:
                    raise AssertionError("native lock descriptor remained valid")
            elif frame.f_code.co_name == "check_boolean" and target >= 0:
                assert not frame.f_locals["result"]
                kernel_errno = int(native.get_last_error())
                observed += 1
        elif event == "c_exception" and location == source and argument is fcntl.flock:
            observed += 1

    sys.setprofile(observe)
    try:
        try:
            read_forward_status(state)
        except ForwardStatusError as error:
            refusal = str(error)
        else:
            raise AssertionError("public reader admitted failed kernel lock")
    finally:
        sys.setprofile(None)
    assert kernel_errno == (6 if os.name == "nt" else errno.EIO) and observed == 1
    after_bytes, after_metadata = status.read_bytes(), status.stat()
    if before != after_bytes or stable_snapshot_metadata(metadata) != stable_snapshot_metadata(
        after_metadata
    ):
        print(
            json.dumps(
                {
                    "before_sha256": hashlib.sha256(before).hexdigest(),
                    "after_sha256": hashlib.sha256(after_bytes).hexdigest(),
                    "before_metadata": list(metadata),
                    "after_metadata": list(after_metadata),
                    "before_times_ns": [
                        metadata.st_atime_ns,
                        metadata.st_mtime_ns,
                        metadata.st_ctime_ns,
                    ],
                    "after_times_ns": [
                        after_metadata.st_atime_ns,
                        after_metadata.st_mtime_ns,
                        after_metadata.st_ctime_ns,
                    ],
                }
            ),
            file=sys.stderr,
        )
    assert before == after_bytes
    assert stable_snapshot_metadata(metadata) == stable_snapshot_metadata(after_metadata)
    assert not list(state.glob(".*.tmp"))
    return {
        "pid": os.getpid(),
        "kernel_lock_error": kernel_errno,
        "actual_lock_refusals": observed,
        "refusal": refusal,
        "bytes_and_metadata_preserved": True,
        "access_time_ns": [metadata.st_atime_ns, after_metadata.st_atime_ns],
        "original_status": original,
    }


if __name__ == "__main__":
    print(json.dumps(_worker(Path(sys.argv[1]))))
