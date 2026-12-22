# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub partition evidence file-boundary regressions
"""Exercise stable reads and new-only durable receipt publication."""

from __future__ import annotations

import hashlib
import multiprocessing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from cross_hub_partition_imports import (
    PartitionEvidenceError,
    publish_json,
    read_output,
    read_regular_bytes,
    sha256_file,
)
from cross_hub_partition_test_support import read_json
from hang_guard import HANG_GUARD_SECONDS


def _publish_result(path: str, marker: str) -> str:
    try:
        publish_json(path, {"marker": marker})
    except (OSError, PartitionEvidenceError) as exc:
        return f"refused:{type(exc).__name__}"
    return f"published:{marker}"


def _publish_worker(path: str, marker: str, queue: multiprocessing.Queue[str]) -> None:
    queue.put(_publish_result(path, marker))


def test_regular_evidence_is_read_exactly_and_hashed(tmp_path: Path) -> None:
    """Accept one bounded regular UTF-8 file through both read surfaces."""
    ordinary = tmp_path / "ordinary.txt"
    ordinary.write_text("evidence\n", encoding="utf-8")
    assert read_regular_bytes(ordinary) == b"evidence\n"
    assert read_output(ordinary) == "evidence"
    assert sha256_file(ordinary) == hashlib.sha256(b"evidence\n").hexdigest()


def test_read_boundary_refuses_indirection_size_and_encoding(tmp_path: Path) -> None:
    """Reject final symlinks, oversized evidence, and non-UTF-8 output."""
    ordinary = tmp_path / "ordinary.txt"
    ordinary.write_text("evidence\n", encoding="utf-8")
    symlink = tmp_path / "symlink.txt"
    symlink.symlink_to(ordinary)
    with pytest.raises(PartitionEvidenceError, match="regular file"):
        read_regular_bytes(symlink)

    oversized = tmp_path / "oversized.txt"
    oversized.write_bytes(b"x" * 1_048_577)
    with pytest.raises(PartitionEvidenceError, match="exceeds 1048576"):
        read_regular_bytes(oversized)

    invalid_utf8 = tmp_path / "invalid.txt"
    invalid_utf8.write_bytes(b"\xff")
    with pytest.raises(PartitionEvidenceError, match="not UTF-8"):
        read_output(invalid_utf8)


def test_publish_boundary_is_strict_new_only_and_non_redirectable(tmp_path: Path) -> None:
    """Refuse non-finite JSON, existing targets, and redirected parents."""
    nonfinite_output = tmp_path / "nonfinite.json"
    with pytest.raises(PartitionEvidenceError, match="cannot be encoded"):
        publish_json(nonfinite_output, {"value": float("nan")})
    assert not nonfinite_output.exists()

    protected = tmp_path / "protected.json"
    protected.write_text("preserve", encoding="utf-8")
    with pytest.raises(PartitionEvidenceError, match="must not already exist"):
        publish_json(protected, {"marker": "replace"})
    assert protected.read_text(encoding="utf-8") == "preserve"

    target = tmp_path / "target.json"
    target.symlink_to(protected)
    with pytest.raises(PartitionEvidenceError, match="must not already exist"):
        publish_json(target, {"marker": "redirect"})

    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    linked_parent = tmp_path / "linked-parent"
    linked_parent.symlink_to(real_parent, target_is_directory=True)
    with pytest.raises(PartitionEvidenceError, match="real directory"):
        publish_json(linked_parent / "receipt.json", {"marker": "redirect"})


def test_concurrent_publish_has_one_winner_without_replacement(tmp_path: Path) -> None:
    """Prove thread and process writers cannot replace or remove a winner."""
    threaded = tmp_path / "threaded.json"
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(_publish_result, str(threaded), marker)
            for marker in ("first", "second")
        ]
    threaded_outcomes = {future.result() for future in futures}
    assert len([item for item in threaded_outcomes if item.startswith("published:")]) == 1
    assert len([item for item in threaded_outcomes if item.startswith("refused:")]) == 1
    assert f"published:{read_json(threaded)['marker']}" in threaded_outcomes

    raced = tmp_path / "raced.json"
    queue: multiprocessing.Queue[str] = multiprocessing.Queue()
    first = multiprocessing.Process(target=_publish_worker, args=(str(raced), "first", queue))
    second = multiprocessing.Process(target=_publish_worker, args=(str(raced), "second", queue))
    first.start()
    second.start()
    first.join(timeout=HANG_GUARD_SECONDS)
    second.join(timeout=HANG_GUARD_SECONDS)
    assert first.exitcode == second.exitcode == 0
    outcomes = {queue.get(timeout=HANG_GUARD_SECONDS), queue.get(timeout=HANG_GUARD_SECONDS)}
    assert len([item for item in outcomes if item.startswith("published:")]) == 1
    assert len([item for item in outcomes if item.startswith("refused:")]) == 1
    winner = read_json(raced)
    assert f"published:{winner['marker']}" in outcomes
    assert raced.stat().st_mode & 0o777 == 0o600
