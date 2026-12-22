# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual permission changes after public input reads
"""Schedule an actual permission mutation after an owned reader's real read."""

from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet import safe_input_files
from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory
from synapse_fleet.safe_input_files import UnsafeInputFileError, read_owner_only_file_nofollow

_WORKER = r"""
import hashlib, json, os, sys
from pathlib import Path
source, path, ready = map(Path, sys.argv[1:4])
sys.path.insert(0, str(source))
from coverage import Coverage
data_file = os.environ.get('COVERAGE_FILE') or str(path.parent/'.coverage.owner-race')
coverage = Coverage(data_file=data_file, data_suffix=True, branch=True,
                    source=['synapse_fleet.safe_input_files'])
coverage.start()
from synapse_fleet.safe_input_files import UnsafeInputFileError, read_owner_only_file_nofollow
expected = path.read_bytes()
assert read_owner_only_file_nofollow(path, label='client key', max_bytes=len(expected)) == expected
observed = []
def after_real_read(frame, event, operation):
    if event != 'c_return':
        return
    if operation is os.read and not observed:
        observed.append('actual_os_read_return')
        if os.name == 'nt':
            return
    elif operation is os.fstat and observed == ['actual_os_read_return'] and os.name == 'nt':
        observed.append('actual_post_read_fstat_return')
    else:
        return
    sys.setprofile(None)
    pending = ready.with_suffix('.pending')
    pending.write_text(json.dumps({'phase':observed[-1], 'owned_pid':os.getpid(),
                                  'parent_pid':os.getppid(), 'os_name':os.name}))
    os.replace(pending, ready)
    assert sys.stdin.readline() == 'permissions_broadened\n'
sys.setprofile(after_real_read)
try:
    read_owner_only_file_nofollow(path, label='client key', max_bytes=len(expected))
except UnsafeInputFileError as error:
    assert str(error) == 'client key changed while it was being read'
    proof = {'refusal':str(error), 'observed':observed, 'os_name':os.name,
             'owned_pid':os.getpid(), 'parent_pid':os.getppid(),
             'baseline_owner_read':True, 'bytes_preserved':path.read_bytes() == expected}
else:
    raise AssertionError('actual post-read permission change was accepted')
finally:
    sys.setprofile(None)
coverage.stop()
coverage.save()
installed = source/'synapse_fleet/safe_input_files.py'
proof['source_sha256'] = hashlib.sha256(installed.read_bytes()).hexdigest()
print(json.dumps(proof), flush=True)
"""


def run_input_owner_race_profile(root: Path) -> dict[str, object]:
    """Change fixture permissions after real content read and prove public refusal.

    The supervised reader waits on its owned stdin after the actual read. The
    parent releases it after changing permissions and checking public refusal,
    so a visible but still-held filesystem witness cannot resume the reader.

    Parameters
    ----------
    root : Path
        Fresh disposable owner-private namespace for the supervised reader.

    Returns
    -------
    dict[str, object]
        Actual read event, changed-permission refusal, restoration and recovery.
    """
    assert not root.exists()
    ensure_owner_directory(root, label="owner race fixture")
    path = root / "credential.bin"
    ready = root / "read-return.json"
    payload = b"owned-credential-\x00\xff\n" * 1024
    atomic_replace_bytes(path, payload, label="client key")
    assert read_owner_only_file_nofollow(path, label="client key") == payload
    source = Path(safe_input_files.__file__).resolve()
    source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
    args = [
        sys.executable,
        "-I",
        "-u",
        "-c",
        _WORKER,
        str(source.parent.parent),
        str(path),
        str(ready),
    ]
    child = subprocess.Popen(
        args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=os.name == "posix",
    )
    record: dict[str, object] = {"kind": "owner_race", "owned_pid": child.pid, "argv": args}
    receipts = os.environ.get("FLEET_INPUT_RECEIPT_DIR")
    permission_changed = False
    try:
        if receipts is not None:
            with (Path(receipts) / ("owner-race-launch-" + uuid.uuid4().hex + ".json")).open(
                "x"
            ) as stream:
                json.dump(
                    {"kind": "owner_race_launch", "owned_pid": child.pid, "argv": args}, stream
                )
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        readiness: dict[str, object] | None = None
        while readiness is None:
            assert child.poll() is None, "owned reader exited before real read"
            assert time.monotonic() < deadline, "real read observation timed out"
            try:
                readiness = json.loads(ready.read_text())
            except (FileNotFoundError, PermissionError):
                time.sleep(0.001)
        expected_events = ["actual_os_read_return"]
        if os.name == "nt":
            expected_events.append("actual_post_read_fstat_return")
        assert readiness["phase"] == expected_events[-1]
        assert child.pid in {readiness["owned_pid"], readiness["parent_pid"]}
        record["readiness"] = readiness
        permission_changed = True
        if os.name == "nt":
            subprocess.run(
                ["icacls.exe", str(path), "/grant", "*S-1-1-0:R"],
                check=True,
                capture_output=True,
                timeout=HANG_GUARD_SECONDS,
            )
        else:
            path.chmod(0o640)
        try:
            read_owner_only_file_nofollow(path, label="client key")
        except UnsafeInputFileError as error:
            refusal = str(error)
            if os.name == "nt":
                assert refusal == "client key owner validation failed"
            else:
                assert refusal == "client key must use mode 0400 or 0600, not 0640"
            record["broad_permission_refusal"] = refusal
        else:
            raise AssertionError("broad fixture permissions accepted before resume")
        stdout, stderr = child.communicate(
            input="permissions_broadened\n", timeout=HANG_GUARD_SECONDS
        )
        record["release_channel"] = "owned stdin after permission mutation and public refusal"
        record.update(exit_code=child.returncode, stdout=stdout, stderr=stderr)
        if receipts is not None:
            with (Path(receipts) / ("owner-race-" + uuid.uuid4().hex + ".json")).open(
                "x"
            ) as stream:
                json.dump(record, stream)
        assert child.returncode == 0, stderr
        assert "Traceback" not in stderr and "Exception ignored" not in stderr
        proof: dict[str, object] = json.loads(stdout)
        record["proof"] = proof
        assert proof["observed"] == expected_events
        assert proof["refusal"] == "client key changed while it was being read"
        assert proof["source_sha256"] == source_hash
        assert proof["bytes_preserved"] is True
    finally:
        try:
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
        finally:
            if permission_changed:
                if os.name == "nt":
                    subprocess.run(
                        ["icacls.exe", str(path), "/remove:g", "*S-1-1-0"],
                        check=True,
                        capture_output=True,
                        timeout=HANG_GUARD_SECONDS,
                    )
                else:
                    path.chmod(0o600)
    assert hashlib.sha256(source.read_bytes()).hexdigest() == source_hash
    assert path.read_bytes() == payload
    assert read_owner_only_file_nofollow(path, label="client key") == payload
    return {
        "os_name": os.name,
        "child": record,
        "bytes_preserved": True,
        "permissions_restored": True,
        "public_recovery": True,
    }
