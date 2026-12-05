# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual package shard workflow regressions
"""Exercise the maintained workflow graph and the real aggregate shell gate."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from shutil import copyfile
from typing import cast

import pytest
import yaml
from tools.ci_shard_schedule import load_snapshot
from tools.ci_shard_workflow import validate_shard_workflow

ROOT = Path(__file__).parents[1]


def _workflow() -> dict[str, object]:
    parsed = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    assert isinstance(parsed, dict)
    return cast("dict[str, object]", parsed)


def _at(workflow: dict[str, object], path: str) -> dict[str, object]:
    value: object = workflow
    for key in path.split("."):
        assert isinstance(value, dict)
        value = value[key]
    assert isinstance(value, dict)
    return cast("dict[str, object]", value)


def _step(workflow: dict[str, object], job: str, name: str) -> dict[str, object]:
    steps = _at(workflow, "jobs." + job)["steps"]
    assert isinstance(steps, list)
    matches = [step for step in steps if step.get("name") == name]
    assert len(matches) == 1
    return cast("dict[str, object]", matches[0])


def test_maintained_workflow_retains_complete_shards_and_original_gates() -> None:
    """The actual shipped graph meets the complete interpreter and coverage contract."""
    validate_shard_workflow(_workflow())


@pytest.mark.parametrize(
    ("path", "field", "value"),
    [
        ("", "jobs", None),
        ("jobs", "tests", {1: "not-string"}),
        ("jobs", "unexpected", {}),
        ("jobs.tests", "steps", None),
        ("jobs.tests.strategy.matrix", "python-version", ["3.12"]),
        ("jobs.tests.strategy.matrix", "shard", None),
        ("jobs.tests.strategy.matrix", "shard", [False, True]),
        ("jobs.tests.strategy.matrix", "shard", [0, 2]),
        ("jobs.tests.strategy", "max-parallel", 9),
        ("jobs.tests.strategy", "fail-fast", True),
        ("jobs.checks.strategy.matrix", "python-version", ["3.12"]),
        ("jobs.quality.strategy.matrix", "python-version", ["3.12"]),
        ("jobs.tests", "needs", []),
        ("jobs.quality", "needs", ["tests"]),
        ("jobs.quality", "if", "success()"),
        ("jobs.timing-history", "needs", ["tests"]),
        ("jobs.timing-history", "if", "always()"),
    ],
)
def test_incomplete_job_graphs_are_refused(path: str, field: str, value: object) -> None:
    """Missing workers, mandatory tool jobs and successful prerequisites refuse qualification."""
    workflow = _workflow()
    owner = workflow if not path else _at(workflow, path)
    owner[field] = value
    with pytest.raises(ValueError):
        validate_shard_workflow(workflow)


@pytest.mark.parametrize(
    ("job", "name", "field", "value"),
    [
        ("quality", "Require every package and tool job", "run", None),
        ("quality", "Require every package and tool job", "run", "true"),
        ("quality", "Require every package and tool job", "env", {}),
        ("tests", "Run package shard", "if", "always()"),
        ("tests", "Run package shard", "name", "omitted"),
        ("tests", "Run package shard", "run", "pytest --cov-fail-under=0"),
        ("tests", "Seal the completed package artifact", "run", "true"),
        ("quality", "Certify complete package coverage", "run", "true"),
        ("checks", "CI tool tests with complete line and branch coverage", "run", "true"),
        ("timing-history", "Merge all qualified interpreter observations", "run", "true"),
    ],
)
def test_changed_or_conditional_mandatory_steps_are_refused(
    job: str,
    name: str,
    field: str,
    value: object,
) -> None:
    """Comments or similarly named jobs cannot replace actual mandatory commands."""
    workflow = _workflow()
    _step(workflow, job, name)[field] = value
    with pytest.raises(ValueError):
        validate_shard_workflow(workflow)


@pytest.mark.parametrize(
    "case",
    [
        "step-type",
        "duplicate-command",
        "late-gate",
        "missing-artifact",
        "duplicate-artifact",
        "conditional-artifact",
        "redirected-artifact",
        "optional-upload",
        "merged-indices",
        "options-type",
    ],
)
def test_artifact_binding_and_first_gate_cannot_be_weakened(case: str) -> None:
    """Require distinct indexed transfers and an initial fail-closed aggregate gate."""
    workflow = _workflow()
    tests = _at(workflow, "jobs.tests")["steps"]
    quality = _at(workflow, "jobs.quality")["steps"]
    assert isinstance(tests, list) and isinstance(quality, list)
    if case == "step-type":
        tests[0] = None
    elif case == "duplicate-command":
        tests.append(dict(_step(workflow, "tests", "Run package shard")))
    elif case == "late-gate":
        quality[0], quality[1] = quality[1], quality[0]
    else:
        steps = quality if case == "merged-indices" else tests
        action = "download" if case == "merged-indices" else "upload"
        transfer = next(
            step
            for step in steps
            if str(step.get("uses", "")).startswith("actions/" + action + "-artifact@")
        )
        if case == "missing-artifact":
            transfer["uses"] = None
        elif case == "duplicate-artifact":
            steps.append(dict(transfer))
        elif case == "conditional-artifact":
            transfer["if"] = "always()"
        elif case == "options-type":
            transfer["with"] = []
        else:
            options = transfer["with"]
            assert isinstance(options, dict)
            if case == "redirected-artifact":
                options["path"] = "elsewhere"
            elif case == "optional-upload":
                options["if-no-files-found"] = "warn"
            else:
                options["merge-multiple"] = True
    with pytest.raises(ValueError):
        validate_shard_workflow(workflow)


@pytest.mark.parametrize("tests", ["success", "failure", "cancelled", "skipped", ""])
@pytest.mark.parametrize("checks", ["success", "failure", "cancelled", "skipped", ""])
def test_actual_aggregate_shell_accepts_only_all_success(tests: str, checks: str) -> None:
    """Run the maintained shell command against all mandatory result pairs."""
    gate = _step(_workflow(), "quality", "Require every package and tool job")
    command = gate["run"]
    assert isinstance(command, str)
    result = subprocess.run(
        ["bash", "-c", command],
        env=dict(os.environ, TEST_RESULT=tests, CHECK_RESULT=checks),
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert (result.returncode == 0) == (tests == checks == "success")


@pytest.mark.parametrize("cache_state", ["missing", "restored", "dangling"])
def test_workflow_selects_baseline_only_with_no_restored_path(
    tmp_path: Path, cache_state: str
) -> None:
    """Run the shipped snapshot selection with real files and a dangling symlink."""
    command = _step(_workflow(), "timings", "Select package timing snapshot")["run"]
    assert isinstance(command, str)
    baseline = ROOT / ".github/ci-shard-baseline.json"
    workspace_baseline = tmp_path / ".github" / baseline.name
    workspace_baseline.parent.mkdir()
    copyfile(baseline, workspace_baseline)
    restored = tmp_path / "timing-cache/timings.json"
    restored.parent.mkdir()
    prior_history = b'{"format":1,"interpreters":{"3.12":{"tests/test_ci_shard_workflow.py":1}}}'
    if cache_state == "restored":
        restored.write_bytes(prior_history)
    if cache_state == "dangling":
        restored.symlink_to(tmp_path / "missing.json")

    result = subprocess.run(
        ["bash", "-c", command],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )

    if cache_state == "missing":
        assert restored.read_bytes() == baseline.read_bytes()
        _, profiles = load_snapshot(restored)
        assert set(profiles) == {"3.11", "3.12", "3.13"}
        assert all(profiles.values())
        assert "using the committed package baseline" in result.stdout
    elif cache_state == "restored":
        assert restored.read_bytes() == prior_history
        assert not result.stdout
    else:
        assert restored.is_symlink()
        assert not result.stdout
        with pytest.raises(ValueError, match="ordinary file"):
            load_snapshot(restored)


def test_workflow_selects_the_snapshot_after_cache_restore() -> None:
    """Reject a fallback step moved ahead of the cache restore."""
    workflow = _workflow()
    bootstrap = _step(workflow, "timings", "Select package timing snapshot")
    steps = _at(workflow, "jobs.timings")["steps"]
    assert isinstance(steps, list)
    steps.remove(bootstrap)
    steps.insert(0, bootstrap)
    with pytest.raises(ValueError, match="restore, select and plan in order"):
        validate_shard_workflow(workflow)


@pytest.mark.parametrize(
    ("job", "name", "field", "value"),
    [
        ("timings", "Restore successful main timing history", "uses", "actions/cache@wrong"),
        ("timings", "Restore successful main timing history", "with", {}),
        ("timings", "Restore successful main timing history", "if", "always()"),
        ("timing-history", "Save JUnit timing history from successful main workers", "if", None),
        (
            "timing-history",
            "Save JUnit timing history from successful main workers",
            "if",
            "github.ref == 'refs/heads/main'",
        ),
        ("timing-history", "Save JUnit timing history from successful main workers", "with", {}),
        ("timings", "Select package timing snapshot", "run", "true"),
        ("timings", "Plan every package lane before any tests run", "id", "replaced"),
        ("timings", "Plan every package lane before any tests run", "run", "true"),
        ("tests", "Run package shard", "env", {"SHARD_COUNT": "999"}),
    ],
)
def test_planner_matrix_and_cache_custody_are_mandatory(
    job: str, name: str, field: str, value: object
) -> None:
    """Refuse incomplete planning and publication outside successful main attempts."""
    workflow = _workflow()
    _step(workflow, job, name)[field] = value
    with pytest.raises(ValueError):
        validate_shard_workflow(workflow)
