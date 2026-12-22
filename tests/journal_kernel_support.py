# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — child-local kernel denial for atomic journal contracts
"""Exercise public metadata operations under an actual Linux syscall policy."""

from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    durable_rename,
    durable_rmdir,
    durable_unlink,
    ensure_owner_directory,
    ensure_owner_subdirectory,
    open_owner_directory_nofollow,
    open_owner_subdirectory_nofollow,
    seal_read_only,
    seal_read_only_at,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_lock import StateDirectoryLock
from synapse_fleet.journal_storage import append_journal, read_journal, replace_cursor
from synapse_fleet.safe_input_files import (
    UnsafeInputFileError,
    read_owner_only_file_nofollow,
    read_regular_file_nofollow,
)

# Legacy calls that architectures with only the *at calls (aarch64) do not
# provide: no process can make them there, while their *at successors, which
# every policy below also names, stay denied.
_LEGACY_SYSCALLS = frozenset({b"mkdir", b"rmdir", b"unlink"})


class _ArgumentComparison(ctypes.Structure):
    """Describe one libseccomp comparison against a syscall argument."""

    _fields_ = [
        ("argument", ctypes.c_uint),
        ("comparison", ctypes.c_uint),
        ("first", ctypes.c_uint64),
        ("second", ctypes.c_uint64),
    ]


def _deny(operation: str, *, descriptor: int | None = None) -> None:
    """Install a kernel refusal only in the disposable calling process."""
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
        ctypes.POINTER(_ArgumentComparison),
    ]
    native.seccomp_rule_add_array.restype = ctypes.c_int
    native.seccomp_load.argtypes = [ctypes.c_void_p]
    native.seccomp_load.restype = ctypes.c_int
    native.seccomp_release.argtypes = [ctypes.c_void_p]
    native.seccomp_release.restype = None
    context = native.seccomp_init(0x7FFF0000)
    if not context:
        raise RuntimeError("kernel policy context unavailable")
    try:
        names = {
            "close-descriptor": (b"close",),
            "secure-ensure": (b"openat",),
            "secure-open": (b"openat",),
            "secure-subdirectory": (b"openat",),
            "secure-seal": (b"openat",),
            "write": (b"write",),
            "rmdir": (b"fsync",),
            "seal": (b"fsync",),
            "directory": (b"mkdir", b"mkdirat"),
            "subdirectory": (b"mkdirat",),
            "rename": (b"renameat", b"renameat2"),
            "chmod": (b"fchmod",),
            "unlink": (b"unlinkat",),
            "remove-directory": (b"rmdir", b"unlinkat"),
        }
        comparisons = (_ArgumentComparison * 2)(
            _ArgumentComparison(0, 6, 2, 0),
            _ArgumentComparison(2, 4, 3, 0),
        )
        guarded = operation.startswith("secure-")
        if guarded:
            flags = (
                os.O_NONBLOCK if operation == "secure-seal" else os.O_DIRECTORY
            ) | os.O_NOFOLLOW
            comparisons = (_ArgumentComparison * 2)(
                _ArgumentComparison(2, 7, flags, flags),
                _ArgumentComparison(0, 6, 2, 0),
            )
        if operation == "close-descriptor":
            assert descriptor is not None and descriptor > 2
            comparisons[0] = _ArgumentComparison(0, 4, descriptor, 0)
            guarded = True
        for name in names[operation]:
            syscall = native.seccomp_syscall_resolve_name(name)
            if syscall < 0 and name in _LEGACY_SYSCALLS:
                continue
            if syscall < 0:
                raise RuntimeError("kernel syscall unavailable")
            result = native.seccomp_rule_add_array(
                context,
                0x00050000 | errno.EIO,
                syscall,
                1 if guarded else (2 if operation == "write" else 0),
                comparisons if guarded or operation == "write" else None,
            )
            if result != 0:
                raise RuntimeError("kernel policy rule failed")
        if native.seccomp_load(context) != 0:
            raise RuntimeError("kernel policy admission failed")
    finally:
        native.seccomp_release(context)


def kernel_refusal(path: Path, operation: str) -> dict[str, object]:
    """Run a public operation in a disposable process under a real kernel denial.

    Parameters
    ----------
    path : Path
        Disposable fixture object beneath a private existing directory.
    operation : str
        Selected public operation and its corresponding syscall policy.

    Returns
    -------
    dict[str, object]
        Actual authored refusal, verified kernel errno and remaining descriptors.
    """
    trace = operation.startswith("handoff-")
    prefix = ["strace", "-qq", "-e", "trace=close", "-e", "status=failed"] if trace else []
    result = subprocess.run(
        [
            *prefix,
            sys.executable,
            str(Path(__file__).with_name("journal_kernel_support.py")),
            operation,
            str(path),
        ],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "Traceback" not in result.stderr, result.stderr
    assert "Exception ignored" not in result.stderr, result.stderr
    receipts = os.environ.get("FLEET_KERNEL_RECEIPT_DIR")
    if receipts is not None:
        identity = hashlib.sha256(os.fsencode(path)).hexdigest()[:16]
        with (Path(receipts) / f"{operation}-{identity}.json").open("x") as record:
            json.dump(
                {"exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr},
                record,
            )
    outcome: dict[str, object] = json.loads(result.stdout)
    if trace:
        failed = [
            line
            for line in result.stderr.splitlines()
            if line.startswith("close(") and "EIO" in line
        ]
        assert len(failed) == 1, result.stderr
        assert failed[0].startswith(f"close({outcome['descriptor']})"), result.stderr
    assert outcome["kernel_errno"] == 5
    return outcome


def _observe_parent_close(path: Path, operation: str) -> None:
    """Deny only the held parent close after traversal in this single-use child."""
    event = {"close-unlink": "os.remove", "close-rmdir": "os.rmdir", "close-rename": "os.rename"}[
        operation
    ]
    held: list[int] = []

    class ArmParentClose:
        """Bind the kernel rule to the actual directory used by the public mutation."""

        # CPython omits audit callbacks from tracing unless the hook opts in.
        __cantrace__ = True

        def __call__(self, name: str, args: tuple[object, ...]) -> None:
            """Select only the requested operation on this fixture leaf."""
            if name != event or args[0] != path.name:
                return
            parent = args[-1]
            assert not held and isinstance(parent, int)
            assert os.path.samestat(os.fstat(parent), path.parent.stat())
            held.append(parent)
            _deny("close-descriptor", descriptor=parent)

    sys.addaudithook(ArmParentClose())
    refusal = None
    try:
        if operation == "close-rename":
            durable_rename(path, path.with_name("destination"), label="segment")
        elif operation == "close-unlink":
            durable_unlink(path, label="segment")
        else:
            durable_rmdir(path, label="segment")
    except JournalIntegrityError as exc:
        cause = exc.__context__
        assert isinstance(cause, OSError) and cause.errno == errno.EIO
        # The kernel refused close, so only child exit can release this descriptor.
        (descriptor,) = held
        assert os.path.samestat(os.fstat(descriptor), path.parent.stat())
        refusal = {"refusal": str(exc), "kernel_errno": cause.errno}
    assert refusal is not None, "metadata operation did not report the failed parent close"
    print(json.dumps(refusal))


def _observe_handoff(path: Path, operation: str) -> None:
    """Refuse one close after a child opens or a journal file reaches its mode check."""
    walking = operation in {"open", "ensure", "read", "lock", "input-regular", "input-owner"}
    held: list[int] = []

    class ArmHandoff:
        """Observe the real traversal or file in this single-use process."""

        __cantrace__ = True

        def __call__(self, name: str, args: tuple[object, ...]) -> None:
            """Select the outgoing parent or the file about to be flushed."""
            if held:
                return
            if walking:
                if name != "open" or args[0] != path.name:
                    return
                (fd,) = (
                    int(link.name)
                    for link in Path("/proc/self/fd").iterdir()
                    if link.is_symlink() and link.samefile(path.parent)
                )
            else:
                if name != "os.chmod" or not isinstance(args[0], int):
                    return
                fd = args[0]
                assert Path(f"/proc/self/fd/{fd}").readlink().parent == path.parent
            held.append(fd)
            _deny("close-descriptor", descriptor=fd)

    sys.addaudithook(ArmHandoff())
    failure = None
    try:
        if operation == "open":
            open_owner_directory_nofollow(path, label="journal")
        elif operation == "ensure":
            ensure_owner_directory(path, label="journal")
        elif operation == "read":
            read_journal(path / "events", "peer")
        elif operation == "lock":
            with ExitStack() as stack:
                stack.enter_context(StateDirectoryLock(path / "state", "handoff"))
        elif operation == "input-regular":
            read_regular_file_nofollow(path, label="input")
        elif operation == "input-owner":
            read_owner_only_file_nofollow(path, label="client key")
        elif operation == "append":
            append_journal(path, "peer", b"new")
        elif operation == "cursor":
            replace_cursor(path, "peer", 12)
        elif operation == "seal":
            seal_read_only(path, label="journal")
        else:
            assert operation == "replace"
            atomic_replace_bytes(path, b"new", label="journal")
    except (JournalIntegrityError, UnsafeInputFileError) as exc:
        cause = exc.__context__
        assert isinstance(cause, OSError) and cause.errno == errno.EIO
        (descriptor,) = held
        if walking:
            assert not any(
                link.is_symlink() and link.samefile(path)
                for link in Path("/proc/self/fd").iterdir()
            ), "new child descriptor leaked"
        failure = {"kernel_errno": cause.errno, "descriptor": descriptor, "refusal": str(exc)}
    assert failure is not None
    print(json.dumps(failure))


def main() -> None:
    """Report refusal and live descriptor custody after the real public operation."""
    operation, argument = sys.argv[1:]
    path = Path(argument)
    if operation.startswith("handoff-"):
        _observe_handoff(path, operation.removeprefix("handoff-"))
        return
    if operation in {"close-rename", "close-unlink", "close-rmdir"}:
        _observe_parent_close(path, operation)
        return
    if operation not in {
        "secure-ensure",
        "secure-open",
        "secure-subdirectory",
        "secure-seal",
        "write",
        "rmdir",
        "seal",
        "directory",
        "subdirectory",
        "rename",
        "chmod",
        "unlink",
        "remove-directory",
        "cursor-write",
    }:
        raise ValueError("unsupported kernel qualification operation")
    probe = open_owner_directory_nofollow(path.parent, label="kernel fixture directory")
    assert probe is not None
    descriptors = sorted(entry.name for entry in Path("/proc/self/fd").iterdir())
    policy = "write" if operation == "cursor-write" else operation
    _deny(policy)
    try:
        if policy == "write":
            sink = os.open(os.devnull, os.O_WRONLY)
            try:
                try:
                    os.write(sink, b"new")
                except OSError as exc:
                    assert exc.errno == errno.EIO
                else:
                    raise AssertionError("kernel write refusal was not installed")
            finally:
                os.close(sink)
        else:
            try:
                if operation.startswith("secure-"):
                    flags = os.O_RDONLY | os.O_NOFOLLOW
                    flags |= os.O_NONBLOCK if operation == "secure-seal" else os.O_DIRECTORY
                    descriptor = os.open(path if operation == "secure-seal" else path.parent, flags)
                    os.close(descriptor)
                elif operation in {"rmdir", "seal"}:
                    os.fsync(probe)
                elif operation == "directory":
                    os.mkdir(path)
                elif operation == "subdirectory":
                    os.mkdir(path.name, dir_fd=probe)
                elif operation == "rename":
                    os.replace(path.name, "destination", src_dir_fd=probe, dst_dir_fd=probe)
                elif operation == "chmod":
                    os.fchmod(probe, 0o700)
                elif operation == "unlink":
                    os.unlink(path.name, dir_fd=probe)
                else:
                    os.rmdir(path)
            except OSError as exc:
                assert exc.errno == errno.EIO
            else:
                raise AssertionError("kernel metadata refusal was not installed")
        try:
            if operation == "cursor-write":
                replace_cursor(path, "peer", 123)
            elif operation == "secure-seal":
                seal_read_only_at(probe, path.name, label="segment")
            elif operation == "secure-ensure":
                ensure_owner_directory(path, label="peer-journal directory")
            elif operation == "secure-open":
                opened = open_owner_directory_nofollow(path, label="peer-journal directory")
                if opened is not None:
                    os.close(opened)
            elif operation == "secure-subdirectory":
                opened = open_owner_subdirectory_nofollow(probe, path.name, label="child directory")
                if opened is not None:
                    os.close(opened)
            elif operation == "write":
                atomic_replace_bytes(path, b"new", label="checkpoint")
            elif operation == "rmdir":
                durable_rmdir(path, label="segment directory")
            elif operation in {"seal", "chmod"}:
                seal_read_only(path, label="segment")
            elif operation == "directory":
                ensure_owner_directory(path, label="segment directory")
            elif operation == "subdirectory":
                opened = ensure_owner_subdirectory(probe, path.name, label="child directory")
                os.close(opened)
            elif operation == "rename":
                durable_rename(path, path.with_name("destination"), label="segment")
            elif operation == "unlink":
                durable_unlink(path, label="segment")
            else:
                durable_rmdir(path, label="segment directory")
        except JournalIntegrityError as exc:
            refusal = str(exc)
        else:
            raise AssertionError("kernel-denied metadata operation succeeded")
        after = sorted(entry.name for entry in Path("/proc/self/fd").iterdir())
        assert after == descriptors, (descriptors, after)
        print(json.dumps({"refusal": refusal, "kernel_errno": errno.EIO, "fds": after}))
    finally:
        os.close(probe)


if __name__ == "__main__":
    main()
