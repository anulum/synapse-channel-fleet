# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub partition offline-proof regressions
"""Pin cross-phase identity, freeze, heal, ordering, and clock contracts."""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from cross_hub_partition_contract_support import offline_args, valid_receipts
from cross_hub_partition_imports import main
from cross_hub_partition_test_support import EDGE_HUB, PEER_HUB, read_json


def test_phase_receipts_compose_into_the_exact_offline_verdict(tmp_path: Path) -> None:
    """Exercise all phase builders and the complete offline proof surface."""
    receipts = valid_receipts(tmp_path)
    verdict = tmp_path / "verdict.json"
    assert main(offline_args(receipts, verdict)) == 0
    document = read_json(verdict)
    assert document["verdict"] == "pass"
    assert document["baseline_cursor"] == document["partition_cursor"] == 1
    assert document["healed_cursor"] == document["settled_cursor"] == 2
    evidence_hashes = document["evidence_sha256"]
    assert isinstance(evidence_hashes, Mapping)
    assert set(evidence_hashes) == set(receipts)
    claims = document["claims"]
    assert isinstance(claims, Mapping)
    assert claims["physical_host_separation_proven"] is False


@pytest.mark.parametrize(
    ("phase", "mutation", "error"),
    [
        ("baseline", "schema_version", "receipt schema is unsupported"),
        ("baseline", "phase", "expected baseline receipt"),
        ("baseline", "run_id", "phase receipts disagree on run_id"),
        ("peer-release", "recorded_at", "phase receipts are out of order"),
        ("partition", "config_sha256", "Fleet config changed"),
        ("partition", "edge_name", "edge identity changed"),
        ("partition", "cursor", "partition advanced"),
        ("partition", "task", "observed state did not freeze"),
        ("heal", "cursor", "heal did not import"),
        ("heal", "settled_cursor", "settled heal cursor"),
        ("heal", "settled_task", "settled heal view is not deterministic"),
    ],
)
def test_offline_refuses_cross_phase_substitutions(
    tmp_path: Path,
    phase: str,
    mutation: str,
    error: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Reject identifiers, cursors, state, config, and convergence substitutions."""
    receipts = valid_receipts(tmp_path)
    target = receipts[phase]
    document: dict[str, Any] = copy.deepcopy(dict(read_json(target)))
    if mutation == "schema_version":
        document["schema_version"] = 2
    elif mutation == "phase":
        document["phase"] = "partition"
    elif mutation == "run_id":
        document["run_id"] = "other-run"
    elif mutation == "recorded_at":
        document["recorded_at"] = 0.0
    elif mutation == "config_sha256":
        document["config_sha256"] = "0" * 64
    elif mutation == "edge_name":
        document["edge_name"] = "other/edge"
    elif mutation == "cursor" and phase == "partition":
        document["sync"]["peer"]["cursor"] = 2
        document["observed"]["peer"]["cursor"] = 2
    elif mutation == "task":
        document["observed"]["tasks"][0]["task_id"] = "other.contest"
    elif mutation == "cursor":
        document["sync"]["peer"]["cursor"] = 1
        document["observed"]["peer"]["cursor"] = 1
    elif mutation == "settled_cursor":
        document["settled_sync"]["peer"]["cursor"] = 3
    elif mutation == "settled_task":
        document["settled_observed"]["tasks"] = [{"task_id": "unexpected"}]
    else:
        raise AssertionError(f"unknown mutation {phase}/{mutation}")
    target.write_text(json.dumps(document), encoding="utf-8")
    verdict = tmp_path / f"refused-{phase}-{mutation}.json"
    assert main(offline_args(receipts, verdict)) == 2
    assert error in capsys.readouterr().err
    assert not verdict.exists()


@pytest.mark.parametrize(
    ("clock_args", "error"),
    [
        ([f"{EDGE_HUB}=0"], "exactly both hubs"),
        ([f"{EDGE_HUB}=0", f"{EDGE_HUB}=0"], "exactly once"),
        ([f"{EDGE_HUB}=0", f"{PEER_HUB}=invalid"], "finite"),
        ([f"{EDGE_HUB}=0", f"{PEER_HUB}=nan"], "finite"),
        ([f"{EDGE_HUB}=0", f"{PEER_HUB}=6"], "exceeds"),
    ],
)
def test_offline_refuses_incomplete_or_warning_clock_evidence(
    tmp_path: Path,
    clock_args: list[str],
    error: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Require exactly two finite, warning-free clock measurements."""
    receipts = valid_receipts(tmp_path)
    arguments = offline_args(receipts, tmp_path / "clock-refused.json")
    clock_index = arguments.index("--clock-skew")
    arguments = arguments[:clock_index]
    for value in clock_args:
        arguments.extend(("--clock-skew", value))
    arguments.extend(("--out", str(tmp_path / "clock-refused.json")))
    assert main(arguments) == 2
    assert error in capsys.readouterr().err


@pytest.mark.parametrize(
    ("threshold", "error"),
    [("-1", "must be non-negative"), ("nan", "must be a finite number")],
)
def test_offline_refuses_invalid_clock_warning_threshold(
    tmp_path: Path,
    threshold: str,
    error: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Require a finite non-negative clock-warning threshold."""
    receipts = valid_receipts(tmp_path)
    arguments = offline_args(receipts, tmp_path / "threshold-refused.json")
    output_index = arguments.index("--out")
    arguments[output_index:output_index] = ["--skew-warn-seconds", threshold]
    assert main(arguments) == 2
    assert error in capsys.readouterr().err
