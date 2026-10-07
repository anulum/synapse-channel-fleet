# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — public precommit refusal and first-writer snapshot tests
"""Exercise counter recovery and first-writer races on the actual host kernel."""

from __future__ import annotations

import errno
import os
import signal
from pathlib import Path

import pytest

from forward_precommit_support import counter_precommit_proof
from forward_snapshot_lock_support import counter_snapshot_lock_proof
from synapse_fleet.claim_forward_status import read_forward_status


@pytest.mark.parametrize("phase", ["signal", "signal-flush"] if os.name == "nt" else ["signal"])
def test_public_counter_cancellation_preserves_status_and_releases_custody(
    tmp_path: Path, phase: str
) -> None:
    """Recover after a real SIGINT interrupts descriptor adoption or temporary flush."""
    state = tmp_path / "interrupted-counter"
    proof = counter_precommit_proof(state, phase)
    assert proof["signal"] == int(signal.SIGINT)
    assert proof["actual_signal_deliveries"] == 1
    assert proof["closed_descriptor_errno"] == errno.EBADF
    boundary = "_write_unlocked"
    if os.name == "nt":
        boundary = "take_handle" if phase == "signal" else "replace_status_bytes"
    assert proof["boundary"] == boundary
    assert proof["bytes_and_metadata_preserved"] is True
    assert proof["temporary_removed"] is True
    snapshot = read_forward_status(state)
    assert snapshot == proof["recovered"] and snapshot is not None
    assert snapshot["counters"]["forwarded"] == 4


def test_public_precommit_flush_failure_preserves_status_and_recovers(tmp_path: Path) -> None:
    """Keep the previous generation when a real temporary flush fails."""
    state = tmp_path / "temporary-sync-counter"
    proof = counter_precommit_proof(state, "sync")
    assert proof["kernel_errno"] == (errno.EBADF if os.name == "nt" else errno.EIO)
    assert proof["actual_flush_exceptions"] == 1
    assert proof["error_type"] == "ForwardStatusError"
    assert proof["bytes_and_metadata_preserved"] is True
    assert proof["temporary_removed"] is True
    snapshot = read_forward_status(state)
    assert snapshot == proof["recovered"] and snapshot is not None
    assert snapshot["counters"]["forwarded"] == 4


def test_public_reader_lock_failure_preserves_status_and_recovers(tmp_path: Path) -> None:
    """Refuse actual native LockFileEx or Linux flock failure without resetting counters."""
    state = tmp_path / "snapshot-lock-counter"
    proof = counter_snapshot_lock_proof(state)
    assert proof["kernel_lock_error"] == (6 if os.name == "nt" else errno.EIO)
    assert proof["actual_lock_refusals"] == 1
    assert proof["bytes_and_metadata_preserved"] is True
    snapshot = read_forward_status(state)
    assert snapshot == proof["recovered"] and snapshot is not None
    assert snapshot["counters"]["forwarded"] == 4


def test_public_cold_reader_observes_independent_first_writer(tmp_path: Path) -> None:
    """Reopen the lock that appears after the reader's real first missing-lock open."""
    state = tmp_path / "first-writer-counter"
    proof = counter_precommit_proof(state, "cold-read")
    assert proof["actual_missing_lock_observed"] is True
    assert isinstance(proof["writer_pid"], int)
    assert proof["writer_pid"] != proof["pid"]
    snapshot = read_forward_status(state)
    assert snapshot == proof["recovered"] and snapshot is not None
    assert snapshot["counters"]["forwarded"] == 4


def test_public_counter_recovers_after_native_descriptor_adoption_refusal(tmp_path: Path) -> None:
    """Preserve counters under real native setter failure or unavailable native backend."""
    state = tmp_path / "descriptor-adoption-counter"
    proof = counter_precommit_proof(state, "inherit")
    native = os.name == "nt"
    assert proof["kernel_errno"] == (errno.EBADF if native else errno.ENOTSUP)
    assert proof["actual_setter_exceptions"] == int(native)
    assert proof["actual_cleanup_exceptions"] == int(native)
    assert proof["bytes_and_metadata_preserved"] is True
    snapshot = read_forward_status(state)
    assert snapshot == proof["recovered"] and snapshot is not None
    assert snapshot["counters"]["forwarded"] == 4
