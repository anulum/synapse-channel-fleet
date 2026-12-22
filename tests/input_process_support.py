# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual input-reader capability and resource profiles
"""Run public input readers in owned isolated interpreters without mocked APIs."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import sysconfig
import uuid
from pathlib import Path

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet import safe_input_files

_WORKER = r"""
import ctypes, errno, hashlib, importlib.util, json, os, sys
from pathlib import Path
source, packages, path, profile = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3]), sys.argv[4]
assert sys.flags.isolated and sys.flags.no_site
sys.path.insert(0, packages)
from coverage import Coverage
sys.path.remove(packages)
sys.path.insert(0, str(source))
assert importlib.util.find_spec('synapse_channel') is None
data_file = os.environ.get('COVERAGE_FILE') or str(path.parent/'.coverage.input-profile')
coverage = Coverage(data_file=data_file, data_suffix=True,
                    branch=True, source=['synapse_fleet.safe_input_files'])
coverage.start()
from synapse_fleet.safe_input_files import (
    UnsafeInputFileError, read_regular_file_nofollow, read_owner_only_file_nofollow,
)
expected = path.read_bytes()
assert read_regular_file_nofollow(path, label='input') == expected
proof = {'profile':profile, 'os_name':os.name, 'core_resolvable':False,
         'source_sha256':hashlib.sha256((source/'synapse_fleet/safe_input_files.py').read_bytes()).hexdigest()}
if profile == 'missing-core':
    if os.name == 'nt':
        try:read_owner_only_file_nofollow(path, label='client key')
        except UnsafeInputFileError as exc:
            assert str(exc) == 'client key owner validation is unavailable in the installed Core'
            proof['refusal'] = str(exc)
        else:raise AssertionError('absent Core owner capability accepted')
    else:
        assert read_owner_only_file_nofollow(path, label='client key') == expected
        proof['posix_owner_proof_independent_of_core'] = True
else:
    assert profile == 'pressure'
    if os.name == 'nt':
        kernel = ctypes.WinDLL('kernel32',use_last_error=True)
        count = kernel.GetProcessHandleCount
        count.argtypes = [ctypes.c_void_p,ctypes.c_void_p]
        count.restype = ctypes.c_int32
        def handle_count():
            value = ctypes.c_uint32()
            assert count(ctypes.c_void_p(-1),ctypes.byref(value))
            return value.value
    else:
        import resource
        previous = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE,(64,previous[1]))
    opened = []
    quota_errno = None
    try:
        for _ in range(8200 if os.name == 'nt' else 600):
            try:opened.append(os.open(os.devnull,os.O_RDONLY))
            except OSError as exc:
                quota_errno = exc.errno
                break
        assert quota_errno == errno.EMFILE
        if os.name == 'nt':before = handle_count()
        for _ in range(3):
            try:read_regular_file_nofollow(path,label='input')
            except UnsafeInputFileError as exc:assert str(exc) == 'input is unavailable'
            else:raise AssertionError('descriptor pressure was bypassed')
        if os.name == 'nt':
            after = handle_count()
            assert after == before
            proof.update(handles_before=before,handles_after=after)
        proof.update(quota_errno=quota_errno,opened=len(opened),refused_reads=3)
    finally:
        for descriptor in reversed(opened):os.close(descriptor)
        if os.name != 'nt':resource.setrlimit(resource.RLIMIT_NOFILE,previous)
assert path.read_bytes() == expected
assert read_regular_file_nofollow(path,label='input') == expected
proof.update(original_bytes_preserved=True,public_recovery=True)
coverage.stop()
coverage.save()
print(json.dumps(proof))
"""


def run_input_profile(path: Path, profile: str) -> dict[str, object]:
    """Exercise real missing-capability or descriptor-pressure input contracts.

    Parameters
    ----------
    path : Path
        Real private fixture created with the public owning API.
    profile : str
        Isolated missing-Core or process-local descriptor-pressure profile.

    Returns
    -------
    dict[str, object]
        Actual kernel identity, source bytes, refusal and recovery observations.
    """
    assert profile in {"missing-core", "pressure"}
    installed = Path(safe_input_files.__file__).resolve()
    before = hashlib.sha256(installed.read_bytes()).hexdigest()
    source = path.parent / ("input-profile-packages-" + profile)
    shutil.copytree(
        installed.parent, source / "synapse_fleet", ignore=shutil.ignore_patterns("__pycache__")
    )
    copied = {
        str(member.relative_to(source)): hashlib.sha256(member.read_bytes()).hexdigest()
        for member in sorted(source.rglob("*"))
        if member.is_file()
    }
    assert all(
        hashlib.sha256((installed.parent.parent / name).read_bytes()).hexdigest() == expected
        for name, expected in copied.items()
    )
    arguments = [
        sys.executable,
        "-I",
        "-S",
        "-c",
        _WORKER,
        str(source),
        sysconfig.get_paths()["purelib"],
        str(path),
        profile,
    ]
    child = subprocess.Popen(
        arguments,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=os.name == "posix",
    )
    try:
        stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
        receipts = os.environ.get("FLEET_INPUT_RECEIPT_DIR")
        if receipts is not None:
            name = profile + "-" + uuid.uuid4().hex + ".json"
            with (Path(receipts) / name).open("x") as record:
                json.dump(
                    {
                        "argv": arguments,
                        "owned_pid": child.pid,
                        "exit_code": child.returncode,
                        "stdout": stdout,
                        "stderr": stderr,
                        "worker_sha256": hashlib.sha256(_WORKER.encode()).hexdigest(),
                    },
                    record,
                )
        assert child.returncode == 0, stderr
        assert "Traceback" not in stderr and "Exception ignored" not in stderr, stderr
        proof: dict[str, object] = json.loads(stdout)
        assert proof["source_sha256"] == before
        assert hashlib.sha256(installed.read_bytes()).hexdigest() == before
        assert proof["original_bytes_preserved"] is True
        assert proof["public_recovery"] is True
        proof["profile_source_root"] = str(source)
        proof["profile_source_members"] = copied
        with (source.parent / ("input-profile-source-" + profile + ".json")).open("x") as record:
            json.dump(proof, record, indent=2)
        return proof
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
