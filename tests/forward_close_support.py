# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — disposable public counter close-failure custody
"""Exercise actual descriptor close errors without replacing any OS function."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from types import FrameType

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet import claim_forward_status
from synapse_fleet.claim_forward_status import (
    FORWARD_STATUS_NAME,
    ForwardStatusError,
    read_forward_status,
    record_forward_metrics,
)

_ZERO = dict.fromkeys(("forwarded", "granted", "denied", "failed", "retries", "deduplicated"), 0)


def counter_close_refusal(state: Path, phase: str) -> dict[str, object]:
    """Supervise an actual close failure in disposable public counter state.

    Parameters
    ----------
    state : Path
        Existing owned state whose counters survive the worker's failure.
    phase : str
        Descriptor kind and public operation, for example ``lock-write``.

    Returns
    -------
    dict[str, object]
        Actual kernel errno, public error type, custody and visible counter evidence.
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
        with (Path(receipts) / f"close-{phase}-{identity}.json").open("x") as stream:
            json.dump(
                {"exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr},
                stream,
            )
    assert result.returncode == 0, result.stderr
    assert not result.stderr, result.stderr
    proof: dict[str, object] = json.loads(result.stdout)
    assert proof["kernel_errno"] == (errno.EBADF if os.name == "nt" else errno.EIO)
    assert proof["observed_close_failures"] == 1
    return proof


def _worker(state: Path, phase: str) -> dict[str, object]:
    """Observe a public close boundary and change only this worker's actual custody."""
    kind, operation = phase.split("-")
    assert kind in {"lock", "directory", "status"} and operation in {"read", "write", "overflow"}
    before = read_forward_status(state)
    assert before is not None
    status = state / FORWARD_STATUS_NAME
    original = status.read_bytes()
    metadata = status.stat()
    source = Path(claim_forward_status.__file__).resolve()
    target = -1
    observed = 0
    kernel_errno = 0
    mechanism = "native actual descriptor invalidation" if os.name == "nt" else "Linux seccomp EIO"

    def observe(frame: FrameType, event: str, argument: object) -> None:
        """Select the real close call and observe its actual kernel exception."""
        nonlocal target, observed, kernel_errno
        if argument is not os.close:
            return
        descriptor = frame.f_locals.get("descriptor")
        if target >= 0:
            if event == "c_exception" and descriptor == target:
                observed += 1
            return
        if event != "c_call" or not isinstance(descriptor, int):
            return
        location = Path(frame.f_code.co_filename).resolve()
        label = frame.f_locals.get("label")
        matches = location == source and (
            (kind == "lock" and label == "claim-forward status lock")
            or (kind == "directory" and label == "claim-forward status directory")
            or (kind == "status" and label == "claim-forward status")
        )
        if os.name == "nt":
            matches = (
                matches
                or (
                    kind == "lock"
                    and frame.f_code.co_name == "read_status_snapshot_bytes"
                    and location == source.with_name("claim_forward_status_windows.py")
                )
                or (
                    kind == "status"
                    and label == "claim-forward status"
                    and location == source.with_name("safe_input_files.py")
                )
            )
        if not matches:
            return
        target = descriptor
        if os.name == "nt":
            os.close(target)
            try:
                os.fstat(target)
            except OSError as error:
                kernel_errno = error.errno or 0
            else:
                raise AssertionError("closed native descriptor remained valid")
        else:
            from forward_kernel_support import _install_failure

            _install_failure(target, close_descriptor=True)
            try:
                os.close(target)
            except OSError as error:
                kernel_errno = error.errno or 0
            else:
                raise AssertionError("kernel admitted the denied close")

    sys.setprofile(observe)
    try:
        try:
            if operation in {"write", "overflow"}:
                record_forward_metrics(state, {**_ZERO, "forwarded": 1}, clock=lambda: 2.0)
            else:
                read_forward_status(state)
        except ForwardStatusError as error:
            refusal = str(error)
            error_type = type(error).__name__
        else:
            raise AssertionError("public close failure was not reported")
    finally:
        sys.setprofile(None)
    assert target >= 0 and observed == 1
    if os.name == "nt":
        try:
            os.fstat(target)
        except OSError as error:
            assert error.errno == errno.EBADF
        else:
            raise AssertionError("native descriptor was reused before custody verification")
        held_until_exit = False
    else:
        os.fstat(target)
        held_until_exit = True
    after = read_forward_status(state)
    assert after is not None
    if operation != "write":
        assert before == after and original == status.read_bytes() and metadata == status.stat()
    else:
        assert after["counters"]["forwarded"] == before["counters"]["forwarded"] + 1
    assert not list(state.glob(".*.tmp"))
    return {
        "pid": os.getpid(),
        "parent_pid": os.getppid(),
        "phase": phase,
        "mechanism": mechanism,
        "kernel_errno": kernel_errno,
        "observed_close_failures": observed,
        "refusal": refusal,
        "error_type": error_type,
        "descriptor_held_until_worker_exit": held_until_exit,
        "visible_status": after,
        "read_bytes_and_metadata_preserved": operation != "write",
    }


if __name__ == "__main__":
    print(json.dumps(_worker(Path(sys.argv[1]), sys.argv[2])))
