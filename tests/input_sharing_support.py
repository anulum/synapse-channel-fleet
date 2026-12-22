# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual public input-reader process sharing profiles
"""Observe native sharing while an owned child reads a real regular input."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import signal
import subprocess
import sys
import sysconfig
import time
import uuid
from pathlib import Path

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet import safe_input_files
from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory
from synapse_fleet.safe_input_files import read_regular_file_nofollow

_WORKER = r"""
import hashlib, json, os, sys, time
from pathlib import Path
source, packages, path = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
assert sys.flags.isolated and sys.flags.no_site
sys.path.insert(0, packages)
from coverage import Coverage
sys.path.remove(packages)
sys.path.insert(0, str(source))
data_file = os.environ.get('COVERAGE_FILE') or str(path.parent.parent/'.coverage.input-sharing')
coverage = Coverage(data_file=data_file, data_suffix=True, branch=True,
                    source=['synapse_fleet.safe_input_files'])
coverage.start()
from synapse_fleet.safe_input_files import UnsafeInputFileError, read_regular_file_nofollow
ready = Path(sys.argv[5])
release = ready.with_suffix('.release')
installed = (source/'synapse_fleet/safe_input_files.py').resolve()
def hold_after_real_read(frame, event, function):
    if event != 'c_return' or function is not os.read:
        return
    if Path(frame.f_code.co_filename).resolve() != installed:
        return
    sys.setprofile(None)
    descriptor = frame.f_locals['descriptor']
    assert os.fstat(descriptor).st_size == int(sys.argv[4])
    pending = ready.with_suffix('.pending')
    pending.write_text(json.dumps({'owned_pid':os.getpid(), 'parent_pid':os.getppid(),
                                  'boundary':'actual os.read returned with descriptor held'}))
    os.replace(pending, ready)
    deadline = time.monotonic()+8
    while not release.exists():
        assert time.monotonic() < deadline, 'sharing observer did not release reader'
        time.sleep(0.001)
sys.setprofile(hold_after_real_read)
try:
    raw = read_regular_file_nofollow(path, label='input', max_bytes=int(sys.argv[4]))
    result = {'read_sha256':hashlib.sha256(raw).hexdigest(), 'bytes':len(raw)}
except UnsafeInputFileError as exc:
    result = {'refusal':str(exc)}
finally:
    sys.setprofile(None)
coverage.stop()
coverage.save()
installed = source/'synapse_fleet/safe_input_files.py'
result['source_sha256'] = hashlib.sha256(installed.read_bytes()).hexdigest()
print(json.dumps(result), flush=True)
"""


def _probe_write_access(path: Path) -> None:
    """Open without truncation; retain the actual Win32 sharing error code."""
    if os.name != "nt":
        descriptor = os.open(path, os.O_WRONLY)
        os.close(descriptor)
        return
    loader = getattr(ctypes, "WinDLL", None)
    last_error = getattr(ctypes, "get_last_error", None)
    error_factory = getattr(ctypes, "WinError", None)
    assert callable(loader) and callable(last_error) and callable(error_factory)
    kernel = loader("kernel32", use_last_error=True)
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
    handle = create(str(path), 0x40000000, 7, None, 3, 0x80, None)
    if handle is None or handle == ctypes.c_void_p(-1).value:
        error = error_factory(last_error())
        assert isinstance(error, OSError)
        raise error
    assert isinstance(handle, int)
    assert close(handle)


def _held_posix_input(pid: int, path: Path) -> bool:
    """Inspect only the owned child descriptors, not a whole-host process tree."""
    try:
        descriptors = tuple(Path(f"/proc/{pid}/fd").iterdir())
    except FileNotFoundError:
        return False
    for descriptor in descriptors:
        try:
            if os.readlink(descriptor) == str(path):
                return True
        except FileNotFoundError:
            continue
    return False


def run_input_sharing_profile(root: Path) -> dict[str, object]:
    """Qualify actual public-reader sharing and recovery on the current kernel.

    Parameters
    ----------
    root : Path
        Fresh disposable namespace containing a bounded sixty-MiB input.

    Returns
    -------
    dict[str, object]
        Original owned child outcomes and observed sharing/refusal/recovery.
    """
    assert not root.exists()
    ensure_owner_directory(root, label="sharing fixture")
    path = root / "input.bin"
    moved = root / "moved.bin"
    payload = b"owned-input-\x00\xff\n" * (4 * 1024 * 1024)
    atomic_replace_bytes(path, payload, label="input")
    expected = hashlib.sha256(payload).hexdigest()
    installed = Path(safe_input_files.__file__).resolve()
    source_hash = hashlib.sha256(installed.read_bytes()).hexdigest()
    _probe_write_access(path)
    attempts: list[dict[str, object]] = []
    readiness_paths: list[Path] = []
    qualified = False
    for number in range(3):
        ready = root / ("sharing-ready-" + uuid.uuid4().hex + ".json")
        readiness_paths.append(ready)
        arguments = [
            sys.executable,
            "-I",
            "-S",
            "-u",
            "-c",
            _WORKER,
            str(installed.parent.parent),
            sysconfig.get_paths()["purelib"],
            str(path),
            str(len(payload)),
            str(ready),
        ]
        child = subprocess.Popen(
            arguments,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=os.name == "posix",
        )
        observation: dict[str, object] = {
            "attempt": number,
            "owned_pid": child.pid,
            "write_refused": False,
            "rename_refused": False,
            "held_posix_input_observed": False,
            "rename_allowed": False,
        }
        try:
            receipts = os.environ.get("FLEET_INPUT_RECEIPT_DIR")
            if receipts is not None:
                with (Path(receipts) / ("sharing-launch-" + uuid.uuid4().hex + ".json")).open(
                    "x"
                ) as f:
                    json.dump(
                        {"kind": "sharing_launch", "owned_pid": child.pid, "argv": arguments}, f
                    )
            readiness_deadline = time.monotonic() + HANG_GUARD_SECONDS
            while not ready.exists():
                assert child.poll() is None, "owned reader exited before readiness"
                assert time.monotonic() < readiness_deadline, "reader readiness timed out"
                time.sleep(0.001)
            readiness: dict[str, object] = json.loads(ready.read_text())
            reader_pid = readiness["owned_pid"]
            parent_pid = readiness["parent_pid"]
            assert isinstance(reader_pid, int) and isinstance(parent_pid, int)
            assert child.pid in {reader_pid, parent_pid}
            observation["readiness"] = readiness
            deadline = time.monotonic() + HANG_GUARD_SECONDS
            while child.poll() is None and time.monotonic() < deadline:
                if os.name == "nt":
                    try:
                        _probe_write_access(path)
                    except OSError as error:
                        assert getattr(error, "winerror", None) == 32
                        observation["write_refused"] = True
                        try:
                            os.replace(path, moved)
                        except OSError as error:
                            assert getattr(error, "winerror", None) == 32
                            observation["rename_refused"] = True
                            qualified = True
                            break
                        else:
                            os.replace(moved, path)
                elif _held_posix_input(reader_pid, path):
                    observation["held_posix_input_observed"] = True
                    _probe_write_access(path)
                    os.replace(path, moved)
                    os.replace(moved, path)
                    observation["rename_allowed"] = True
                    qualified = True
                    break
            ready.with_suffix(".release").write_text("sharing observed")
            stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
            result: dict[str, object] = json.loads(stdout)
            observation.update(
                argv=arguments,
                exit_code=child.returncode,
                result=result,
                stdout=stdout,
                stderr=stderr,
            )
            attempts.append(observation)
            if receipts is not None:
                with (Path(receipts) / ("sharing-" + uuid.uuid4().hex + ".json")).open("x") as f:
                    json.dump(observation, f)
            assert child.returncode == 0, stderr
            assert "Traceback" not in stderr and "Exception ignored" not in stderr
            assert result["source_sha256"] == source_hash
            if "read_sha256" in result:
                assert result["read_sha256"] == expected
            else:
                assert os.name == "posix"
                assert result["refusal"] == "input changed while it was being read"
            if qualified:
                break
        finally:
            if child.poll() is None:
                if os.name == "nt":
                    subprocess.run(
                        ["taskkill.exe", "/PID", str(child.pid), "/T", "/F"],
                        check=True,
                        capture_output=True,
                        timeout=HANG_GUARD_SECONDS,
                    )
                else:
                    os.killpg(child.pid, signal.SIGKILL)
            child.communicate(timeout=HANG_GUARD_SECONDS)
    assert qualified, attempts
    assert hashlib.sha256(installed.read_bytes()).hexdigest() == source_hash
    assert not moved.exists() and path.read_bytes() == payload
    _probe_write_access(path)
    os.replace(path, moved)
    os.replace(moved, path)
    assert read_regular_file_nofollow(path, label="input", max_bytes=len(payload)) == payload
    path.unlink()
    for ready in readiness_paths:
        ready.unlink()
        ready.with_suffix(".release").unlink()
    root.rmdir()
    return {
        "os_name": os.name,
        "fixture_bytes": len(payload),
        "attempts": attempts,
        "namespace_bytes_preserved": True,
        "public_recovery": True,
        "temporary_fixture_removed": True,
    }
