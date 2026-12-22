# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual receipt publication under kernel storage pressure
"""Fail a public receipt write using a bounded OS fixture and prove recovery."""

from __future__ import annotations

import errno
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from hang_guard import HANG_GUARD_SECONDS
from otel_test_support import (
    COLLECTOR_BASE,
    NOW,
    TRACE_ENDPOINT,
    sample_receipt,
    sample_snapshot,
)
from synapse_fleet.federated_otel import build_federated_otel_projection
from synapse_fleet.journal_atomic import ensure_owner_directory
from synapse_fleet.otel_receipt import build_export_receipt
from synapse_fleet.otel_receipt_io import read_export_receipt, write_export_receipt


def qualify_pressure(root: Path) -> dict[str, object]:
    """Exercise real publication failure and recovery inside an existing owned root.

    Parameters
    ----------
    root : Path
        Dedicated fixture directory on the bounded Windows volume or Linux disk.

    Returns
    -------
    dict[str, object]
        Actual kernel errno, rejected payload size and verified recovery outcome.
    """
    ensure_owner_directory(root, label="owned receipt pressure fixture")
    snapshot = sample_snapshot(root / "state")
    batch = build_federated_otel_projection(snapshot.logs(), service_name="s" * 1048576)
    large = build_export_receipt(
        snapshot,
        batch,
        collector_base=COLLECTOR_BASE,
        collector_traces_endpoint=TRACE_ENDPOINT,
        generated_at=NOW,
    )
    payload_bytes = len(json.dumps(large.to_dict(), indent=2, sort_keys=True).encode()) + 1
    target = root / "receipt.json"
    free_at_failure = 0
    ballast_bytes = 0
    ballast = root / "ballast.bin"
    if os.name == "nt":
        with ballast.open("xb", buffering=0) as sink:
            while shutil.disk_usage(root).free > 512 * 1024 + 65536:
                assert ballast_bytes < 64 * 1024 * 1024, "fixture exceeded bounded volume"
                written = sink.write(b"x" * 65536)
                assert written == 65536
                ballast_bytes += written
            os.fsync(sink.fileno())
        free_at_failure = shutil.disk_usage(root).free
        assert 0 < free_at_failure < payload_bytes
    else:
        import resource
        import signal

        previous_limit = resource.getrlimit(resource.RLIMIT_FSIZE)
        previous_signal = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (512 * 1024, previous_limit[1]))
    try:
        try:
            write_export_receipt(target, large)
        except OSError as exc:
            actual_errno = exc.errno
            assert actual_errno == (errno.ENOSPC if os.name == "nt" else errno.EFBIG)
        else:
            raise AssertionError("bounded kernel pressure did not refuse the public writer")
        assert not target.exists(), "unpublished evidence survived failed publication"
    finally:
        if os.name == "nt":
            ballast.unlink(missing_ok=True)
        else:
            resource.setrlimit(resource.RLIMIT_FSIZE, previous_limit)
            signal.signal(signal.SIGXFSZ, previous_signal)
    recovered = sample_receipt(root / "recovery-state")
    assert write_export_receipt(target, recovered) == target
    assert read_export_receipt(target) == recovered
    return {
        "kernel_errno": actual_errno,
        "payload_bytes": payload_bytes,
        "free_at_failure": free_at_failure,
        "ballast_bytes": ballast_bytes,
        "unpublished_evidence_absent": True,
        "same_target_round_trip_recovered": True,
        "flush_failure_qualified": False,
    }


def linux_pressure(root: Path) -> dict[str, object]:
    """Isolate Linux file-size limits and signals in one bounded owned child.

    Parameters
    ----------
    root : Path
        New task-owned fixture directory.

    Returns
    -------
    dict[str, object]
        Child kernel outcome after successful exit and join.
    """
    child = subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), str(root)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
    finally:
        if child.poll() is None:
            child.kill()
            child.communicate(timeout=HANG_GUARD_SECONDS)
    record = {
        "owned_pid": child.pid,
        "joined": child.poll() is not None,
        "exit_code": child.returncode,
        "stdout": stdout,
        "stderr": stderr,
    }
    with root.with_suffix(".child.json").open("x", encoding="utf-8") as handle:
        json.dump(record, handle)
    assert child.returncode == 0 and not stderr, record
    outcome: dict[str, object] = json.loads(stdout)
    return outcome


if __name__ == "__main__":
    print(json.dumps(qualify_pressure(Path(sys.argv[1]))))
