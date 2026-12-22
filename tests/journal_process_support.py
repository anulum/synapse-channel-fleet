# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — process scheduling for actual journal namespace races
"""Schedule real syscall delays without replacing kernel results or Fleet functions."""

from __future__ import annotations

import json
import os
import select
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

from hang_guard import HANG_GUARD_SECONDS


def run_delayed_operation(
    directory: Path,
    *,
    worker: str,
    arguments: list[str],
    delay: str,
    observe: Callable[[str], bool],
    compete: Callable[[], None],
    receipt_name: str,
) -> tuple[str, str]:
    """Run one owned process group and compete at an observed syscall boundary.

    Parameters
    ----------
    directory : Path
        Existing disposable directory holding the original trace.
    worker : str
        Child program using the public production operation.
    arguments : list[str]
        Literal child arguments.
    delay : str
        Strace delay selector; it must retain the actual kernel result.
    observe : Callable[[str], bool]
        Predicate recognizing the intended boundary in the real syscall trace.
    compete : Callable[[], None]
        Actual competing filesystem operation in the owning test process.
    receipt_name : str
        Unique filename stem for optional original operation receipts.

    Returns
    -------
    tuple[str, str]
        Complete post-readiness child output and original syscall trace.
    """
    assert ":delay_enter=" in delay and ":error=" not in delay and ":retval=" not in delay
    trace = directory / f"{receipt_name}.trace"
    child = subprocess.Popen(
        [
            "strace",
            "-qq",
            "-o",
            str(trace),
            "-e",
            "trace=openat,mkdirat,write,renameat,unlinkat",
            "-e",
            f"inject={delay}",
            sys.executable,
            "-B",
            "-c",
            worker,
            *arguments,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        assert child.stdout is not None
        pipe = child.stdout.fileno()
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        readiness = b""
        while not readiness.endswith(b"\n"):
            assert time.monotonic() < deadline, "child did not announce its actual process"
            assert select.select([pipe], [], [], 0.1)[0] or child.poll() is None
            if not select.select([pipe], [], [], 0)[0]:
                continue
            part = os.read(pipe, 4096)
            assert part, "child exited before readiness"
            readiness += part
            assert len(readiness) < 4096
        ready = json.loads(readiness)
        assert child.pid in {ready["pid"], ready["parent_pid"]}
        while True:
            calls = trace.read_text() if trace.exists() else ""
            if observe(calls):
                break
            assert child.poll() is None, "child exited before the intended syscall boundary"
            assert time.monotonic() < deadline, "child did not reach the intended syscall"
            time.sleep(0.005)
        assert child.poll() is None
        compete()
        stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
        calls = trace.read_text()
        receipts = os.environ.get("FLEET_PROCESS_RECEIPT_DIR")
        if receipts is not None:
            with (Path(receipts) / f"{receipt_name}.json").open("x") as record:
                json.dump(
                    {
                        "pid": child.pid,
                        "exit_code": child.returncode,
                        "readiness": readiness.decode(),
                        "stdout": stdout,
                        "stderr": stderr,
                        "trace": calls,
                    },
                    record,
                )
        assert child.returncode == 0, stderr
        assert "Traceback" not in stderr, stderr
        assert "Exception ignored" not in stderr, stderr
        return stdout, calls
    finally:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
        child.communicate(timeout=HANG_GUARD_SECONDS)
