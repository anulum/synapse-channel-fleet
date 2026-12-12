# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — measured journal report checks
"""Check raw journal measurements, summary units and sample limits."""

import json
import math
import os
import runpy
import statistics
import sys
from itertools import accumulate
from pathlib import Path

import journal_benchmark
import pytest
from synapse_channel.federation_api.models import StoredEvent


def test_real_journal_report(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exercise the CLI on fresh real mirrors and recompute its two-sample uncertainty."""
    monkeypatch.setattr(sys, "argv", ["journal_benchmark.py", "--samples", "2"])
    runpy.run_path(str(Path(journal_benchmark.__file__)), run_name="__main__")
    report = json.loads(capsys.readouterr().out)
    assert report["format"] == 1
    assert report["journal_backend"] == os.name
    assert report["clock_resolution_seconds"] > 0
    assert [row["events"] for row in report["batches"]] == [1, 64]
    for batch in report["batches"]:
        assert set(batch["operations"]) == {"encode", "decode", "append", "reopen_read"}
        for measurement in batch["operations"].values():
            a, b = measurement["samples_ns"]
            assert a > 0 and b > 0
            assert measurement["median_ns"] == statistics.median([a, b])
            assert measurement["mean_ns"] == (a + b) / 2
            assert math.isclose(measurement["mean_standard_uncertainty_ns"], abs(a - b) / 2)


def test_asymmetric_journal_report(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exercise real mirrors with fixed clock readings so mean and median must differ."""
    # Each batch has a warmup and three runs. Encoding and decoding share a boundary.
    ticks = accumulate(
        step
        for duration in (9, 1, 2, 6) * 2
        for step in (1, duration, duration, 1, duration, 1, duration)
    )
    monkeypatch.setattr(journal_benchmark, "perf_counter_ns", ticks.__next__)
    journal_benchmark.main(["--samples", "3"])
    report = json.loads(capsys.readouterr().out)
    for batch in report["batches"]:
        for measurement in batch["operations"].values():
            assert measurement["samples_ns"] == [1, 2, 6]
            assert measurement["median_ns"] == 2
            assert measurement["mean_ns"] == 3
            assert math.isclose(measurement["mean_standard_uncertainty_ns"], math.sqrt(7 / 3))


@pytest.mark.parametrize("count", ["1", "31"])
def test_sample_bounds(count: str) -> None:
    """Require enough observations for variance and bound the work per run."""
    with pytest.raises(SystemExit) as exc:
        journal_benchmark.main(["--samples", count])
    assert exc.value.code == 2


def test_wrong_replay_discards_the_observation() -> None:
    """Detect missing events and a stale cursor even when one agrees."""
    event = StoredEvent(seq=5, ts=1.0, kind="task_update", payload={})
    with pytest.raises(RuntimeError, match="discarded"):
        journal_benchmark.verify_replay([event], [], 5)
    with pytest.raises(RuntimeError, match="discarded"):
        journal_benchmark.verify_replay([event], [event], 4)
