# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual NT syscall error translation and platform refusal
"""Exercise real invalid-handle results through the typed native syscall boundary."""

from __future__ import annotations

import ctypes
import errno
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.nt_file_api import NtFileApi, native_file_api
from synapse_fleet.nt_file_types import FileAttributeTagInfo, IoStatusBlock

_PRESSURE_WORKER = r"""
import ctypes, errno, json, os, sys
from pathlib import Path
from synapse_fleet.claim_forward_status import (
    FORWARD_STATUS_NAME, ForwardStatusError, read_forward_status, record_forward_metrics,
)
from synapse_fleet.nt_file_api import native_file_api
root = Path(sys.argv[1])
delta = dict.fromkeys(('forwarded', 'granted', 'denied', 'failed', 'retries', 'deduplicated'), 0)
expected = record_forward_metrics(root, {**delta, 'forwarded': 3}, clock=lambda: 1.0)
status = root / FORWARD_STATUS_NAME
original = status.read_bytes()
names = sorted(p.name for p in root.iterdir())
raw = None
if os.name == 'nt':
    api = native_file_api()
    raw = api.function('kernel', 'CreateFileW')('NUL', 0x80000000, 3, None, 3, 0, None)
    assert raw is not None and raw != ctypes.c_void_p(-1).value
else:
    import resource
    previous = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, previous[1]))
opened = []
quota_errno = None
transfer_errno = None
closed_raw = None
refused = False
try:
    for _ in range(8_200 if os.name == 'nt' else 600):
        try:
            opened.append(os.open(os.devnull, os.O_RDONLY))
        except OSError as exc:
            quota_errno = exc.errno
            break
    assert quota_errno == errno.EMFILE
    if os.name == 'nt':
        try:
            unexpected = api.take_handle(int(raw), writable=False)
        except OSError as exc:
            transfer_errno = exc.errno
            try:
                api.check_boolean(api.function('kernel', 'CloseHandle')(raw))
            except OSError as closed:
                closed_raw = getattr(closed, 'winerror', None) == 6
            raw = None
        else:
            os.close(unexpected)
            raw = None
        assert transfer_errno == errno.EMFILE and closed_raw is True
    try:
        record_forward_metrics(root, {**delta, 'forwarded': 2})
    except ForwardStatusError:
        refused = True
    assert refused
finally:
    for descriptor in reversed(opened):
        os.close(descriptor)
    if os.name == 'nt':
        if raw is not None:
            api.function('kernel', 'CloseHandle')(raw)
    else:
        resource.setrlimit(resource.RLIMIT_NOFILE, previous)
assert status.read_bytes() == original
assert sorted(p.name for p in root.iterdir()) == names
assert read_forward_status(root) == expected
updated = record_forward_metrics(root, {**delta, 'forwarded': 2})
assert updated['counters']['forwarded'] == 5
print(json.dumps(dict(quota_errno=quota_errno, transfer_errno=transfer_errno,
    closed_raw=closed_raw, refused=refused, opened=len(opened), recovered=updated)))
"""


def test_public_counter_refuses_descriptor_exhaustion_and_recovers_after_pressure(
    tmp_path: Path,
) -> None:
    """Real process-local descriptor exhaustion refuses mutation and releases raw handles."""
    child = subprocess.Popen(
        [sys.executable, "-c", _PRESSURE_WORKER, str(tmp_path / "pressure-counters")],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=os.name == "posix",
    )
    try:
        stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
        assert child.returncode == 0, stderr
        result = json.loads(stdout)
        assert result["quota_errno"] == errno.EMFILE
        assert result["refused"] is True
        assert result["recovered"]["counters"]["forwarded"] == 5
        if os.name == "nt":
            assert result["transfer_errno"] == errno.EMFILE
            assert result["closed_raw"] is True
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
                child.kill()
            child.wait(timeout=HANG_GUARD_SECONDS)
        if child.stdout is not None:
            child.stdout.close()
        if child.stderr is not None:
            child.stderr.close()


def test_native_syscall_boundary_refuses_unavailable_or_invalid_kernel_handles() -> None:
    """Unsupported hosts refuse loading; native failed BOOL/status/security calls raise."""
    if os.name != "nt":
        with pytest.raises(OSError) as unavailable:
            NtFileApi()
        assert unavailable.value.errno == errno.ENOTSUP
        return
    api = native_file_api()
    information = FileAttributeTagInfo()
    with pytest.raises(OSError) as boolean:
        api.check_boolean(
            api.function("kernel", "GetFileInformationByHandleEx")(
                0, 9, ctypes.byref(information), ctypes.sizeof(information)
            )
        )
    assert getattr(boolean.value, "winerror", None) == 6
    block = IoStatusBlock()
    flag = ctypes.c_uint32()
    with pytest.raises(OSError) as status:
        api.check_status(
            int(
                api.function("nt", "NtQueryInformationFile")(
                    0, ctypes.byref(block), ctypes.byref(flag), ctypes.sizeof(flag), 71
                )
            )
        )
    assert getattr(status.value, "winerror", None) == 6
    security = ctypes.c_void_p()
    with pytest.raises(OSError) as permission:
        api.check_windows_error(
            int(
                api.function("security", "GetSecurityInfo")(
                    0, 1, 0x5, None, None, None, None, ctypes.byref(security)
                )
            )
        )
    assert getattr(permission.value, "winerror", None) == 6
    assert security.value is None
