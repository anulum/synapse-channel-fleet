# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub live phase-receipt regressions
"""Exercise exact claim/release outputs and the peer claim timeline."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import cast

import pytest

from cross_hub_partition_contract_support import (
    baseline_case,
    common_args,
    heal_case,
    observed_document,
    partition_case,
    status_document,
    write_json,
    write_text,
)
from cross_hub_partition_imports import PartitionEvidenceError, build_phase_evidence, main
from cross_hub_partition_test_support import NAMESPACE, RUN_ID, read_json


def test_baseline_refuses_non_grant_and_non_partitioned_denial(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Require exact peer grant plus exact local partitioned refusal."""
    case = baseline_case(tmp_path)
    case.peer_claim.write_text("claim denied", encoding="utf-8")
    case.edge_denial.write_text(
        f"claim denied for '{RUN_ID}.baseline-denial': claim refused: this hub does not own "
        f"namespace '{NAMESPACE}' (remote)",
        encoding="utf-8",
    )
    assert main(case.arguments) == 2
    assert "peer contest claim" in capsys.readouterr().err
    assert not case.output.exists()


def test_baseline_refuses_a_remote_denial_even_after_an_exact_peer_grant(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Distinguish the partitioned state from a merely remote namespace."""
    case = baseline_case(tmp_path)
    case.edge_denial.write_text(
        f"claim denied for '{RUN_ID}.baseline-denial': claim refused: this hub does not own "
        f"namespace '{NAMESPACE}' (remote)",
        encoding="utf-8",
    )
    assert main(case.arguments) == 2
    assert "exact partitioned refusal" in capsys.readouterr().err
    assert not case.output.exists()


def _peer_release_arguments(tmp_path: Path, timeline_document: object) -> tuple[list[str], Path]:
    release = write_text(tmp_path, "release.txt", f"released '{RUN_ID}.contest'")
    timeline = write_json(tmp_path, "timeline.json", timeline_document)
    output = tmp_path / "peer-release.json"
    return (
        [
            "peer-release",
            *common_args("peer-test-host", output),
            "--release-output",
            str(release),
            "--timeline",
            str(timeline),
        ],
        output,
    )


def _valid_timeline() -> dict[str, object]:
    return {
        "kind": "task_timeline",
        "records": [
            {
                "kind": "claim",
                "task_id": f"{RUN_ID}.contest",
                "owner": f"{NAMESPACE}/peer",
                "seq": 1,
                "ts": 1.0,
            },
            {"kind": "release", "task_id": f"{RUN_ID}.contest", "seq": 2, "ts": 2.0},
        ],
    }


def _timeline_records(document: dict[str, object]) -> list[dict[str, object]]:
    value = document["records"]
    assert isinstance(value, list)
    assert all(isinstance(row, dict) for row in value)
    return cast("list[dict[str, object]]", value)


@pytest.mark.parametrize(
    ("mutation", "error"),
    [
        ("kind", "not a task timeline"),
        ("length", "exactly claim then release"),
        ("order", "not claim then release"),
        ("task", "task id mismatch"),
        ("owner", "claimant mismatch"),
        ("sequence", "does not follow its claim"),
    ],
)
def test_peer_release_refuses_ambiguous_timeline(
    tmp_path: Path,
    mutation: str,
    error: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Require a direct claim-then-release timeline for the exact contest."""
    timeline = _valid_timeline()
    if mutation == "kind":
        timeline["kind"] = "events"
    elif mutation == "length":
        timeline["records"] = _timeline_records(timeline)[:1]
    elif mutation == "order":
        _timeline_records(timeline)[0]["kind"] = "release"
    elif mutation == "task":
        _timeline_records(timeline)[1]["task_id"] = "other"
    elif mutation == "owner":
        _timeline_records(timeline)[0]["owner"] = "other"
    elif mutation == "sequence":
        _timeline_records(timeline)[1]["seq"] = 1
    arguments, output = _peer_release_arguments(tmp_path, timeline)
    assert main(arguments) == 2
    assert error in capsys.readouterr().err
    assert not output.exists()


def test_peer_release_refuses_non_exact_release_output(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Bind timeline evidence to the exact successful release capture."""
    arguments, output = _peer_release_arguments(tmp_path, _valid_timeline())
    release_index = arguments.index("--release-output") + 1
    Path(arguments[release_index]).write_text("released 'other'", encoding="utf-8")
    assert main(arguments) == 2
    assert "exact release output" in capsys.readouterr().err
    assert not output.exists()


def test_partition_requires_a_recorded_fail_closed_fetch(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Reject a partition receipt whose sync status claims no transport failure."""
    baseline = baseline_case(tmp_path)
    case = partition_case(tmp_path, config=baseline.config, state_dir=baseline.state_dir)
    case.status.write_text(
        json.dumps(
            status_document(cursor=1, failures=0, error=None, caught_up=False, last_success=None)
        ),
        encoding="utf-8",
    )
    case.observed.write_text(
        json.dumps(observed_document(cursor=1, failures=0, last_success=None, contested=True)),
        encoding="utf-8",
    )
    assert main(case.arguments) == 2
    assert "did not record a fail-closed transport error" in capsys.readouterr().err
    assert not case.output.exists()


@pytest.mark.parametrize(
    ("mutation", "error"),
    [
        ("cursor", "second healed sync changed the cursor"),
        ("semantic", "second healed render is not semantically idempotent"),
        ("contest", "still carries the released peer contest"),
    ],
)
def test_heal_requires_one_deterministic_merge_without_retained_contest(
    tmp_path: Path,
    mutation: str,
    error: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Reject cursor drift, semantic drift, and stale contest state after heal."""
    baseline = baseline_case(tmp_path)
    case = heal_case(tmp_path, config=baseline.config, state_dir=baseline.state_dir)
    if mutation == "cursor":
        case.settled_status.write_text(
            json.dumps(
                status_document(cursor=3, failures=0, error=None, caught_up=True, last_success=23.0)
            ),
            encoding="utf-8",
        )
        case.settled_observed.write_text(
            json.dumps(observed_document(cursor=3, failures=0, last_success=23.0, contested=False)),
            encoding="utf-8",
        )
    elif mutation == "semantic":
        document = dict(read_json(case.settled_observed))
        document["progress_notes"] = 1
        case.settled_observed.write_text(json.dumps(document), encoding="utf-8")
    else:
        case.observed.write_text(
            json.dumps(observed_document(cursor=2, failures=0, last_success=22.0, contested=True)),
            encoding="utf-8",
        )
        case.settled_observed.write_text(
            json.dumps(observed_document(cursor=2, failures=0, last_success=23.0, contested=True)),
            encoding="utf-8",
        )
    assert main(case.arguments) == 2
    assert error in capsys.readouterr().err
    assert not case.output.exists()


def test_phase_dispatch_refuses_non_live_action() -> None:
    """Keep offline composition outside the live phase dispatcher."""
    with pytest.raises(PartitionEvidenceError, match="unknown partition evidence action"):
        build_phase_evidence("offline", argparse.Namespace())
