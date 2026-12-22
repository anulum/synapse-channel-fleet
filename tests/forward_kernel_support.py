# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — isolated kernel failures during public counter persistence
"""Qualify counter refusal and commit ambiguity through actual Linux syscalls."""

from __future__ import annotations

import ctypes
import errno
import fcntl
import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import FrameType

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet import claim_forward_status
from synapse_fleet.claim_forward_status import (
    FORWARD_STATUS_NAME,
    ForwardStatusCommitAmbiguousError,
    ForwardStatusError,
    read_forward_status,
    record_forward_metrics,
)
from synapse_fleet.journal_atomic import ensure_owner_directory


class _Comparison(ctypes.Structure):
    """Describe one real syscall argument constraint for libseccomp."""

    _fields_ = [
        ("argument", ctypes.c_uint),
        ("comparison", ctypes.c_uint),
        ("first", ctypes.c_uint64),
        ("second", ctypes.c_uint64),
    ]


def _install_failure(
    descriptor: int | None,
    *,
    lock_operation: int | None = None,
    lock_open: bool = False,
    close_descriptor: bool = False,
    descriptor_syscall: bytes = b"fsync",
    extra_close_descriptor: bool = False,
) -> None:
    """Apply one child-local rule to a real flush, open, or lock syscall boundary."""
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
        ctypes.POINTER(_Comparison),
    ]
    native.seccomp_rule_add_array.restype = ctypes.c_int
    native.seccomp_load.argtypes = [ctypes.c_void_p]
    native.seccomp_load.restype = ctypes.c_int
    native.seccomp_release.argtypes = [ctypes.c_void_p]
    native.seccomp_release.restype = None
    context = native.seccomp_init(0x7FFF0000)
    if not context:
        raise RuntimeError("counter kernel policy unavailable")
    try:
        if lock_operation is not None:
            comparison = _Comparison(1, 4, lock_operation, 0)
            syscall_name = b"flock"
        elif lock_open:
            comparison = _Comparison(
                2, 7, os.O_ACCMODE | os.O_CREAT | os.O_NOFOLLOW, os.O_RDWR | os.O_NOFOLLOW
            )
            syscall_name = b"openat"
        elif descriptor is None:
            flags = os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            comparison = _Comparison(2, 7, flags, flags)
            syscall_name = b"openat"
        else:
            comparison = _Comparison(0, 4, descriptor, 0)
            syscall_name = b"close" if close_descriptor else descriptor_syscall
        syscall = native.seccomp_syscall_resolve_name(syscall_name)
        assert syscall >= 0
        assert (
            native.seccomp_rule_add_array(
                context, 0x00050000 | errno.EIO, syscall, 1, ctypes.byref(comparison)
            )
            == 0
        )
        if descriptor is not None and extra_close_descriptor:
            close_syscall = native.seccomp_syscall_resolve_name(b"close")
            assert close_syscall >= 0
            assert (
                native.seccomp_rule_add_array(
                    context, 0x00050000 | errno.EIO, close_syscall, 1, ctypes.byref(comparison)
                )
                == 0
            )
        assert native.seccomp_load(context) == 0
    finally:
        native.seccomp_release(context)


def counter_kernel_refusal(state: Path, phase: str) -> dict[str, object]:
    """Run a supervised public counter update under one child-local kernel policy.

    Parameters
    ----------
    state : Path
        Existing disposable owned counter state, retained after the failure.
    phase : str
        Persistence, snapshot-lock, writer-lock, or unlock-close fallback boundary.

    Returns
    -------
    dict[str, object]
        Actual syscall errno, public refusal, descriptor custody and visible counters.
    """
    traced = os.name == "posix" and phase in {
        "file-sync",
        "temporary-close",
        "temporary-chmod",
        "temporary-chmod-close",
    }
    prefix = ["strace", "-qq", "-e", "trace=close", "-e", "status=failed"] if traced else []
    result = subprocess.run(
        [*prefix, sys.executable, str(Path(__file__)), str(state), phase],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    receipts = os.environ.get("FLEET_FORWARD_RECEIPT_DIR")
    if receipts is not None:
        identity = hashlib.sha256(os.fsencode(state)).hexdigest()[:16]
        with (Path(receipts) / f"{phase}-{identity}.json").open("x") as stream:
            json.dump(
                {"exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr},
                stream,
            )
    assert result.returncode == 0, result.stderr
    if traced:
        stderr_lines = result.stderr.splitlines()
        unexpected_stderr = [line for line in stderr_lines if not line.startswith("close(")]
        assert not unexpected_stderr, result.stderr
    else:
        assert not result.stderr, result.stderr
    proof: dict[str, object] = json.loads(result.stdout)
    if traced:
        target = proof["temporary_descriptor"]
        assert isinstance(target, int) and target >= 0
        failed_closes = [
            line for line in result.stderr.splitlines() if line.startswith(f"close({target})")
        ]
        if phase in {"temporary-close", "temporary-chmod-close"}:
            assert len(failed_closes) == 1, result.stderr
            assert "EIO" in failed_closes[0], result.stderr
        else:
            assert failed_closes == [], result.stderr
    assert proof["kernel_errno"] == errno.EIO
    return proof


def _lock_boundary_proof(state: Path, phase: str) -> dict[str, object]:
    """Exercise public lock refusal or close fallback with an actual kernel denial."""
    source = Path(claim_forward_status.__file__).resolve()
    before = read_forward_status(state)
    status = state / FORWARD_STATUS_NAME
    original = status.read_bytes() if before is not None else None
    ensure_owner_directory(state, label="counter lock fixture")
    descriptors = sorted(p.name for p in Path("/proc/self/fd").iterdir())
    probe_path = state / ".kernel-lock-probe"
    probe = os.open(probe_path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    operations = {
        "writer-lock": fcntl.LOCK_EX,
        "reader-lock": fcntl.LOCK_SH,
        "unlock": fcntl.LOCK_UN,
    }
    try:
        if phase == "reader-lock-open":
            _install_failure(None, lock_open=True)
            try:
                unexpected = os.open(probe_path, os.O_RDWR | os.O_NOFOLLOW)
            except OSError as error:
                assert error.errno == errno.EIO
            else:
                os.close(unexpected)
                raise AssertionError("kernel admitted refused snapshot-lock open")
        else:
            if phase == "unlock":
                fcntl.flock(probe, fcntl.LOCK_EX)
            _install_failure(None, lock_operation=operations[phase])
            try:
                fcntl.flock(probe, operations[phase])
            except OSError as error:
                assert error.errno == errno.EIO
            else:
                raise AssertionError("kernel admitted refused lock syscall")
    finally:
        os.close(probe)
        probe_path.unlink()
    observed: list[str] = []

    def observe_refusal(frame: FrameType, event: str, operation: object) -> None:
        """Record actual C-level exceptions during production public calls."""
        if event != "c_exception" or Path(frame.f_code.co_filename).resolve() != source:
            return
        if phase == "reader-lock-open" and operation is os.open:
            observed.append("actual_production_lock_open_exception")
        elif phase != "reader-lock-open" and operation is fcntl.flock:
            observed.append("actual_production_flock_exception")

    delta = dict.fromkeys(
        ("forwarded", "granted", "denied", "failed", "retries", "deduplicated"), 0
    )
    delta["forwarded"] = 1
    refusal: str | None = None
    after = before
    sys.setprofile(observe_refusal)
    try:
        if phase == "unlock":
            first = record_forward_metrics(state, delta, clock=lambda: 1.0)
            after = record_forward_metrics(state, delta, clock=lambda: 2.0)
            initial = 0 if before is None else before["counters"]["forwarded"]
            assert first["counters"]["forwarded"] == initial + 1
            assert after["counters"]["forwarded"] == initial + 2
            assert read_forward_status(state) == after
        else:
            try:
                if phase.startswith("reader-"):
                    read_forward_status(state)
                else:
                    record_forward_metrics(state, delta, clock=lambda: 2.0)
            except ForwardStatusError as error:
                refusal = str(error)
            else:
                raise AssertionError("kernel-denied public lock boundary succeeded")
            assert (
                refusal
                == {
                    "writer-lock": "claim-forward status lock is unavailable",
                    "reader-lock": "claim-forward status snapshot is unavailable",
                    "reader-lock-open": "claim-forward status snapshot lock is unavailable",
                }[phase]
            )
            assert (status.read_bytes() if status.exists() else None) == original
    finally:
        sys.setprofile(None)
    assert len(observed) == (3 if phase == "unlock" else 1)
    contender_proof: dict[str, object] | None = None
    if phase == "unlock":
        contender = subprocess.run(
            [sys.executable, str(Path(__file__)), str(state), "contender"],
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
            check=False,
        )
        assert contender.returncode == 0, contender.stderr
        contender_document = json.loads(contender.stdout)
        assert contender_document["pid"] != os.getpid()
        assert contender_document["parent_pid"] == os.getpid()
        assert contender_document["snapshot"] == after
        contender_proof = {
            "exit_code": contender.returncode,
            "stdout": contender.stdout,
            "stderr": contender.stderr,
        }
    assert sorted(p.name for p in Path("/proc/self/fd").iterdir()) == descriptors
    assert sorted(p.name for p in state.iterdir()) == (
        [".claim-forward-status.lock", FORWARD_STATUS_NAME]
        if after is not None
        else [".claim-forward-status.lock"]
    )
    return {
        "owned_pid": os.getpid(),
        "phase": phase,
        "kernel_errno": errno.EIO,
        "observed": observed,
        "refusal": refusal,
        "ambiguous": False,
        "descriptor_custody_preserved": True,
        "close_released_lock_in_live_process": phase == "unlock",
        "independent_contender": contender_proof,
        "visible_status": after,
        "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
    }


def main() -> None:
    """Observe real public persistence boundaries, then report their actual kernel refusal."""
    state, phase = Path(sys.argv[1]), sys.argv[2]
    if phase == "contender":
        descriptor = os.open(state / ".claim-forward-status.lock", os.O_RDWR | os.O_NOFOLLOW)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(descriptor)
        print(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "parent_pid": os.getppid(),
                    "snapshot": read_forward_status(state),
                }
            )
        )
        return
    if phase in {"writer-lock", "reader-lock", "reader-lock-open", "unlock"}:
        assert os.name == "posix"
        print(json.dumps(_lock_boundary_proof(state, phase)))
        return
    assert os.name == "posix" and phase in {
        "temporary-open",
        "file-sync",
        "directory-sync",
        "temporary-close",
        "temporary-chmod",
        "temporary-chmod-close",
    }
    source = Path(claim_forward_status.__file__).resolve()
    before = read_forward_status(state)
    assert before is not None
    before_bytes = (state / FORWARD_STATUS_NAME).read_bytes()
    descriptors = sorted(p.name for p in Path("/proc/self/fd").iterdir())
    observed: list[str] = []
    temporary_descriptor = -1

    def install_after_boundary(frame: FrameType, event: str, operation: object) -> None:
        """Schedule denial only after the production call completed on a real object."""
        nonlocal temporary_descriptor
        if Path(frame.f_code.co_filename).resolve() != source:
            return
        if "temporary" not in frame.f_locals:
            return
        if phase in {"temporary-chmod", "temporary-chmod-close"}:
            if event != "c_call" or operation is not os.fchmod:
                return
            target = frame.f_locals["descriptor"]
            expected_type = stat.S_ISREG
        elif event != "c_return":
            return
        elif phase in {"file-sync", "temporary-close"} and operation is os.fchmod:
            target = frame.f_locals["descriptor"]
            expected_type = stat.S_ISREG
        elif phase == "directory-sync" and operation is os.replace:
            target = frame.f_locals["directory_descriptor"]
            expected_type = stat.S_ISDIR
        else:
            return
        assert isinstance(target, int) and expected_type(os.fstat(target).st_mode)
        sys.setprofile(None)
        if phase == "file-sync":
            temporary_descriptor = target
            observed.append("actual_fchmod_return")
            _install_failure(target)
            try:
                os.fsync(target)
            except OSError as error:
                assert error.errno == errno.EIO
            else:
                raise AssertionError("kernel did not refuse descriptor flush")
        elif phase == "directory-sync":
            observed.append("actual_replace_return")
            _install_failure(target)
            try:
                os.fsync(target)
            except OSError as error:
                assert error.errno == errno.EIO
            else:
                raise AssertionError("kernel did not refuse descriptor flush")
        elif phase == "temporary-close":
            temporary_descriptor = target
            observed.append("actual_fchmod_return")
            _install_failure(target, close_descriptor=True)
        elif phase == "temporary-chmod":
            temporary_descriptor = target
            observed.append("actual_fchmod_call")
            _install_failure(target, descriptor_syscall=b"fchmod")
        else:
            temporary_descriptor = target
            observed.append("actual_fchmod_call")
            _install_failure(target, descriptor_syscall=b"fchmod", extra_close_descriptor=True)

    if phase == "temporary-open":
        _install_failure(None)
        try:
            probe = os.open(state / ".kernel-open-probe", os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW)
        except OSError as error:
            assert error.errno == errno.EIO
        else:
            os.close(probe)
            raise AssertionError("kernel did not refuse exclusive temporary open")
        observed.append("actual_exclusive_open_errno")
    else:
        sys.setprofile(install_after_boundary)
    delta = dict.fromkeys(
        ("forwarded", "granted", "denied", "failed", "retries", "deduplicated"), 0
    )
    delta["forwarded"] = 1
    try:
        record_forward_metrics(state, delta, clock=lambda: 2.0)
    except ForwardStatusError as error:
        refusal = str(error)
        ambiguous = isinstance(error, ForwardStatusCommitAmbiguousError)
    else:
        raise AssertionError("kernel-denied public counter update succeeded")
    finally:
        sys.setprofile(None)
    assert len(observed) == 1
    assert ambiguous == (phase == "directory-sync")
    after = read_forward_status(state)
    assert after is not None
    if ambiguous:
        assert after["counters"]["forwarded"] == before["counters"]["forwarded"] + 1
        assert "do not retry blindly" in refusal
    else:
        assert after == before and (state / FORWARD_STATUS_NAME).read_bytes() == before_bytes
        assert refusal == "claim-forward status is unwritable"
    if phase in {"temporary-close", "temporary-chmod-close"}:
        assert temporary_descriptor >= 0
        os.fstat(temporary_descriptor)
        assert sorted(p.name for p in Path("/proc/self/fd").iterdir()) == sorted(
            [*descriptors, str(temporary_descriptor)]
        )
    else:
        assert sorted(p.name for p in Path("/proc/self/fd").iterdir()) == descriptors
    assert sorted(p.name for p in state.iterdir()) == [
        ".claim-forward-status.lock",
        FORWARD_STATUS_NAME,
    ]
    print(
        json.dumps(
            {
                "owned_pid": os.getpid(),
                "phase": phase,
                "kernel_errno": errno.EIO,
                "observed": observed,
                "refusal": refusal,
                "ambiguous": ambiguous,
                "descriptor_custody_preserved": True,
                "temporary_descriptor": temporary_descriptor,
                "visible_status": after,
                "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            }
        )
    )


if __name__ == "__main__":
    main()
