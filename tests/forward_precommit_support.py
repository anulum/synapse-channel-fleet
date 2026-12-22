# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real precommit failure and first-writer race custody
"""Supervise actual public counter faults and a concurrent first commit."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from types import FrameType

from forward_read_support import stable_snapshot_metadata
from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet import claim_forward_status
from synapse_fleet.claim_forward_status import (
    FORWARD_STATUS_NAME,
    ForwardStatusError,
    read_forward_status,
    record_forward_metrics,
)
from synapse_fleet.journal_atomic import ensure_owner_directory

_ZERO = dict.fromkeys(("forwarded", "granted", "denied", "failed", "retries", "deduplicated"), 0)
_WRITER = """
import json, os, sys
from synapse_fleet.claim_forward_status import record_forward_metrics
delta = dict.fromkeys(('forwarded', 'granted', 'denied', 'failed', 'retries', 'deduplicated'), 0)
status = record_forward_metrics(sys.argv[1], {**delta, 'forwarded': 3}, clock=lambda: 1.0)
print(json.dumps({'pid': os.getpid(), 'status': status}))
"""


def counter_precommit_proof(state: Path, phase: str) -> dict[str, object]:
    """Supervise one disposable counter write or first-reader race.

    Parameters
    ----------
    state : Path
        Fresh owned state, independent of live Fleet journals.
    phase : str
        Temporary flush failure, first-writer lock appearance, native adoption
        failure or real SIGINT cancellation before publication.

    Returns
    -------
    dict[str, object]
        Public refusal, recovery and actual descriptor or writer evidence.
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
        with (Path(receipts) / f"precommit-{phase}-{identity}.json").open("x") as stream:
            json.dump(
                {"exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr},
                stream,
            )
    assert result.returncode == 0, result.stderr
    assert not result.stderr, result.stderr
    proof: dict[str, object] = json.loads(result.stdout)
    if phase in {"sync", "signal", "signal-flush"}:
        assert read_forward_status(state) == proof["original_status"]
        proof["recovered"] = record_forward_metrics(
            state, {**_ZERO, "forwarded": 1}, clock=lambda: 3.0
        )
    return proof


def _sync_failure(state: Path) -> dict[str, object]:
    """Fail the actual owned temporary descriptor before public replacement."""
    original = record_forward_metrics(state, {**_ZERO, "forwarded": 3}, clock=lambda: 1.0)
    status = state / FORWARD_STATUS_NAME
    before = status.read_bytes()
    metadata = status.stat()
    source = Path(claim_forward_status.__file__).resolve()
    target = -1
    observed = 0
    kernel_errno = 0

    def observe(frame: FrameType, event: str, argument: object) -> None:
        """Select the real temporary flush and observe its kernel exception."""
        nonlocal target, observed, kernel_errno
        if argument is not os.fsync:
            return
        location = Path(frame.f_code.co_filename).resolve()
        expected_source = (
            source.with_name("claim_forward_status_windows.py") if os.name == "nt" else source
        )
        expected_function = "replace_status_bytes" if os.name == "nt" else "_write_unlocked"
        if location != expected_source or frame.f_code.co_name != expected_function:
            return
        if target >= 0:
            if event == "c_exception":
                observed += 1
            return
        if event != "c_call":
            return
        descriptor = frame.f_locals.get("descriptor")
        assert isinstance(descriptor, int) and descriptor >= 0
        temporary = frame.f_locals.get("temporary")
        assert isinstance(temporary, str) and temporary.endswith(".tmp")
        target = descriptor
        if os.name == "nt":
            os.close(target)
        else:
            from forward_kernel_support import _install_failure

            _install_failure(target)
        try:
            os.fsync(target)
        except OSError as error:
            kernel_errno = error.errno or 0
        else:
            raise AssertionError("owned temporary flush did not fail")

    sys.setprofile(observe)
    try:
        try:
            record_forward_metrics(state, {**_ZERO, "forwarded": 1}, clock=lambda: 2.0)
        except ForwardStatusError as error:
            refusal = str(error)
            error_type = type(error).__name__
        else:
            raise AssertionError("failed precommit flush was admitted")
    finally:
        sys.setprofile(None)
    assert target >= 0 and observed == 1
    assert kernel_errno == (errno.EBADF if os.name == "nt" else errno.EIO)
    assert error_type == "ForwardStatusError" and refusal == "claim-forward status is unwritable"
    after_bytes, after_metadata = status.read_bytes(), status.stat()
    assert before == after_bytes
    assert stable_snapshot_metadata(metadata) == stable_snapshot_metadata(after_metadata)
    assert read_forward_status(state) == original
    assert not list(state.glob(".*.tmp"))
    return {
        "pid": os.getpid(),
        "phase": "sync",
        "kernel_errno": kernel_errno,
        "actual_flush_exceptions": observed,
        "error_type": error_type,
        "refusal": refusal,
        "bytes_and_metadata_preserved": True,
        "access_time_ns": [metadata.st_atime_ns, after_metadata.st_atime_ns],
        "temporary_removed": True,
        "original_status": original,
    }


def _signal_cancellation(state: Path, phase: str) -> dict[str, object]:
    """Interrupt the public writer before commit and verify its owned cleanup."""
    original = record_forward_metrics(state, {**_ZERO, "forwarded": 3}, clock=lambda: 1.0)
    status = state / FORWARD_STATUS_NAME
    before, metadata = status.read_bytes(), status.stat()
    source = Path(claim_forward_status.__file__).resolve()
    adoption = os.name == "nt" and phase == "signal"
    boundary = source.with_name("nt_file_api.py") if adoption else source
    function = "take_handle" if adoption else "_write_unlocked"
    if os.name == "nt" and not adoption:
        boundary, function = (
            source.with_name("claim_forward_status_windows.py"),
            "replace_status_bytes",
        )
    call = os.set_inheritable if adoption else os.fsync
    target = -1
    observed = 0

    def observe(frame: FrameType, event: str, argument: object) -> None:
        """Deliver a genuine SIGINT at the selected precommit operation."""
        nonlocal target, observed
        if observed or event != "c_call" or argument is not call:
            return
        if Path(frame.f_code.co_filename).resolve() != boundary:
            return
        if frame.f_code.co_name != function:
            return
        descriptor = frame.f_locals.get("descriptor")
        assert isinstance(descriptor, int) and descriptor >= 0
        os.fstat(descriptor)
        target, observed = descriptor, observed + 1
        signal.raise_signal(signal.SIGINT)

    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler
    sys.setprofile(observe)
    try:
        try:
            record_forward_metrics(state, {**_ZERO, "forwarded": 1}, clock=lambda: 2.0)
        except KeyboardInterrupt:
            interrupted = True
        else:
            raise AssertionError("precommit signal did not cancel the public writer")
    finally:
        sys.setprofile(None)
    assert interrupted and observed == 1 and target >= 0
    try:
        os.fstat(target)
    except OSError as error:
        closed_errno = error.errno or 0
    else:
        raise AssertionError("cancelled writer retained its owned descriptor")
    assert closed_errno == errno.EBADF
    after_bytes, after_metadata = status.read_bytes(), status.stat()
    assert before == after_bytes
    assert stable_snapshot_metadata(metadata) == stable_snapshot_metadata(after_metadata)
    assert read_forward_status(state) == original
    assert not list(state.glob(".*.tmp"))
    return {
        "pid": os.getpid(),
        "phase": phase,
        "signal": int(signal.SIGINT),
        "actual_signal_deliveries": observed,
        "boundary": function,
        "closed_descriptor_errno": closed_errno,
        "bytes_and_metadata_preserved": True,
        "access_time_ns": [metadata.st_atime_ns, after_metadata.st_atime_ns],
        "temporary_removed": True,
        "original_status": original,
    }


def _first_writer(state: Path) -> dict[str, object]:
    """Commit from an independent process after the reader's real missing-lock open."""
    ensure_owner_directory(state, label="first-writer counter fixture")
    assert list(state.iterdir()) == []
    source = Path(claim_forward_status.__file__).resolve()
    boundary = source.with_name("claim_forward_status_windows.py") if os.name == "nt" else source
    function = "open_status_lock" if os.name == "nt" else "_open_lock"
    writer: dict[str, object] = {}
    observed = 0

    def observe(frame: FrameType, event: str, result: object) -> None:
        """Publish a real first generation after the initial lock open fails."""
        nonlocal observed, writer
        if observed or event != "return" or result is not None:
            return
        if Path(frame.f_code.co_filename).resolve() != boundary or frame.f_code.co_name != function:
            return
        if frame.f_locals.get("create") is not False:
            return
        assert not (state / ".claim-forward-status.lock").exists()
        assert not (state / FORWARD_STATUS_NAME).exists()
        observed += 1
        child = subprocess.run(
            [sys.executable, "-c", _WRITER, str(state)],
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
            check=False,
        )
        assert child.returncode == 0, child.stderr
        assert not child.stderr, child.stderr
        writer = json.loads(child.stdout)

    sys.setprofile(observe)
    try:
        snapshot = read_forward_status(state)
    finally:
        sys.setprofile(None)
    assert observed == 1
    assert snapshot == writer["status"] and snapshot is not None
    assert snapshot["counters"]["forwarded"] == 3
    assert (state / ".claim-forward-status.lock").is_file()
    recovered = record_forward_metrics(state, {**_ZERO, "forwarded": 1}, clock=lambda: 2.0)
    assert recovered["counters"]["forwarded"] == 4
    return {
        "pid": os.getpid(),
        "phase": "cold-read",
        "actual_missing_lock_observed": True,
        "writer_pid": writer["pid"],
        "snapshot": snapshot,
        "recovered": recovered,
    }


def _inherit_failure(state: Path) -> dict[str, object]:
    """Refuse actual descriptor adoption failure and recover through the public writer."""
    original = record_forward_metrics(state, {**_ZERO, "forwarded": 3}, clock=lambda: 1.0)
    status = state / FORWARD_STATUS_NAME
    before = status.read_bytes()
    metadata = status.stat()
    target = -1
    observed = 0
    cleanup = 0
    kernel_errno = 0
    source = Path(claim_forward_status.__file__).resolve().with_name("nt_file_api.py")

    def observe(frame: FrameType, event: str, argument: object) -> None:
        """Invalidate only the test worker's actual descriptor before its setter."""
        nonlocal target, observed, cleanup, kernel_errno
        if Path(frame.f_code.co_filename).resolve() != source:
            return
        if frame.f_code.co_name != "take_handle":
            return
        if target >= 0:
            if event == "c_exception" and argument is os.set_inheritable:
                observed += 1
            elif event == "c_exception" and argument is os.close:
                cleanup += 1
            return
        if event != "c_call" or argument is not os.set_inheritable:
            return
        descriptor = frame.f_locals.get("descriptor")
        assert isinstance(descriptor, int) and descriptor >= 0
        target = descriptor
        os.close(target)
        try:
            os.fstat(target)
        except OSError as error:
            kernel_errno = error.errno or 0
        else:
            raise AssertionError("invalidated adoption descriptor remained valid")

    if os.name == "nt":
        sys.setprofile(observe)
        try:
            try:
                record_forward_metrics(state, {**_ZERO, "forwarded": 1}, clock=lambda: 2.0)
            except ForwardStatusError as error:
                refusal = str(error)
            else:
                raise AssertionError("invalid descriptor adoption was admitted")
        finally:
            sys.setprofile(None)
        assert target >= 0 and kernel_errno == errno.EBADF and observed == cleanup == 1
        assert refusal == "claim-forward status directory is unavailable"
    else:
        from synapse_fleet.nt_file_api import NtFileApi

        try:
            NtFileApi()
        except OSError as error:
            kernel_errno = error.errno or 0
            refusal = str(error)
        else:
            raise AssertionError("unsupported native backend was admitted")
        assert kernel_errno == errno.ENOTSUP
    after_bytes, after_metadata = status.read_bytes(), status.stat()
    assert before == after_bytes
    assert stable_snapshot_metadata(metadata) == stable_snapshot_metadata(after_metadata)
    assert read_forward_status(state) == original
    assert not list(state.glob(".*.tmp"))
    recovered = record_forward_metrics(state, {**_ZERO, "forwarded": 1}, clock=lambda: 3.0)
    assert recovered["counters"]["forwarded"] == 4
    return {
        "pid": os.getpid(),
        "phase": "inherit",
        "kernel_errno": kernel_errno,
        "actual_setter_exceptions": observed,
        "actual_cleanup_exceptions": cleanup,
        "refusal": refusal,
        "bytes_and_metadata_preserved": True,
        "access_time_ns": [metadata.st_atime_ns, after_metadata.st_atime_ns],
        "recovered": recovered,
    }


if __name__ == "__main__":
    root, operation = Path(sys.argv[1]), sys.argv[2]
    assert operation in {"sync", "cold-read", "inherit", "signal", "signal-flush"}
    if operation == "inherit":
        result = _inherit_failure(root)
    elif operation in {"signal", "signal-flush"}:
        result = _signal_cancellation(root, operation)
    else:
        result = _sync_failure(root) if operation == "sync" else _first_writer(root)
    print(json.dumps(result))
