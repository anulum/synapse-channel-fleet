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
from typing import cast

import pytest
import yaml
from tools.ci_shard_workflow import validate_shard_workflow

from hang_guard import HANG_GUARD_SECONDS

ROOT = Path(__file__).parents[1]


def _workflow() -> dict[str, object]:
    parsed = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    assert isinstance(parsed, dict)
    parsed["on"] = parsed.pop(True)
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
        ("jobs.ci-gate", "name", "wrong-required-check"),
        ("jobs.ci-gate", "needs", ["quality"]),
        ("jobs.ci-gate", "if", "success()"),
        ("jobs.ci-gate", "permissions", {"contents": "read"}),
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
        ("tests", "Install hash-locked dependencies", "run", "true"),
        ("tests", "Install hash-locked dependencies", "env", {"PYTHON_PROFILE": "3.13"}),
        ("tests", "Check package types at runtime", "run", "true"),
        ("tests", "Check package types at runtime", "if", "false"),
        ("tests", "Run package shard", "if", "always()"),
        ("tests", "Run package shard", "name", "omitted"),
        ("tests", "Run package shard", "run", "pytest --cov-fail-under=0"),
        ("tests", "Install the hash-locked pytest-randomly plugin", "run", "true"),
        ("tests", "Install the hash-locked pytest-randomly plugin", "if", "false"),
        ("tests", "Seal the completed package artifact", "run", "true"),
        ("quality", "Certify complete package coverage", "run", "true"),
        ("checks", "CI tool tests with complete line and branch coverage", "run", "true"),
        ("timing-history", "Merge all qualified interpreter observations", "run", "true"),
        ("ci-gate", "Require the complete Fleet CI workflow", "run", "true"),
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


def test_runtime_types_and_coverage_use_distinct_ordered_steps() -> None:
    """The required typed run must complete before uninstrumented measurements."""
    workflow = _workflow()
    steps = _at(workflow, "jobs.tests")["steps"]
    assert isinstance(steps, list)
    runtime = _step(workflow, "tests", "Check package types at runtime")
    steps.remove(runtime)
    steps.append(runtime)
    with pytest.raises(ValueError, match="runtime type checks must precede coverage"):
        validate_shard_workflow(workflow)


@pytest.mark.parametrize("status", ["success", "failure", "cancelled", "skipped", ""])
def test_required_ci_shell_reports_only_terminal_success(status: str) -> None:
    """Run the actual branch protection check on every terminal dependency state."""
    command = _step(_workflow(), "ci-gate", "Require the complete Fleet CI workflow")["run"]
    assert isinstance(command, str)
    result = subprocess.run(
        ["bash", "-e", "-c", command],
        env={**os.environ, "TIMING_HISTORY_RESULT": status},
        check=False,
    )
    assert (result.returncode == 0) is (status == "success")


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
        timeout=HANG_GUARD_SECONDS,
    )
    assert (result.returncode == 0) == (tests == checks == "success")


def test_workflow_selects_the_snapshot_after_cache_restore() -> None:
    """Reject a fallback step moved ahead of the cache restore."""
    workflow = _workflow()
    bootstrap = _step(workflow, "timings", "Select package timing snapshot")
    steps = _at(workflow, "jobs.timings")["steps"]
    assert isinstance(steps, list)
    steps.remove(bootstrap)
    steps.insert(0, bootstrap)
    with pytest.raises(ValueError, match="choose, restore, select and plan in order"):
        validate_shard_workflow(workflow)


@pytest.mark.parametrize(
    ("job", "name", "field", "value"),
    [
        ("timings", "Restore package timing history", "uses", "actions/cache@wrong"),
        ("timings", "Restore package timing history", "with", {}),
        ("timings", "Restore package timing history", "id", "wrong"),
        ("timings", "Choose package timing cache key", "id", "wrong"),
        ("timings", "Choose package timing cache key", "shell", "sh"),
        ("timings", "Select package timing snapshot", "env", {}),
        ("timings", "Restore package timing history", "if", "always()"),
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


@pytest.mark.parametrize(
    ("path", "field", "value"),
    [
        ("on.workflow_dispatch.inputs.timing_history", "type", "string"),
        ("on.workflow_dispatch.inputs.timing_history", "required", False),
        ("on.workflow_dispatch.inputs.timing_history", "options", ["cold"]),
        ("on.workflow_dispatch.inputs.measurement_sha", "required", False),
        ("on.workflow_dispatch.inputs.measurement_sha", "type", "number"),
        ("on.workflow_dispatch.inputs.warm_run_attempt", "type", "number"),
        ("concurrency", "group", "fleet-main"),
    ],
)
def test_timing_dispatch_retains_measurement_inputs_and_concurrency(
    path: str, field: str, value: object
) -> None:
    """Refuse to weaken input typing or share timing dispatch concurrency with push CI."""
    workflow = _workflow()
    _at(workflow, path)[field] = value
    with pytest.raises(ValueError, match="timing measurements require"):
        validate_shard_workflow(workflow)


_SHARD_ENV = {
    "SHARD_COUNT": "${{ needs.timings.outputs.count }}",
    "SHARD_INDEX": "${{ matrix.shard }}",
    "PYTHON_PROFILE": "${{ matrix.python-version }}",
}


@pytest.mark.parametrize(
    ("job", "name", "env", "message"),
    [
        ("tests", "Run package shard", {**_SHARD_ENV, "SHARD_INDEX": "0"}, "environment changed"),
        (
            "tests",
            "Run package shard",
            {**_SHARD_ENV, "PYTHON_PROFILE": "3.12"},
            "environment changed",
        ),
        (
            "tests",
            "Run package shard",
            {**_SHARD_ENV, "EXTRA": "${{ github.event.pull_request.title }}"},
            "environment changed",
        ),
        ("tests", "Seal the completed package artifact", {}, "environment changed"),
        (
            "quality",
            "Certify complete package coverage",
            {"SHARD_COUNT": "999"},
            "planned count",
        ),
    ],
    ids=["fixed-index", "fixed-profile", "extra-binding", "seal-unbound", "verify-count"],
)
def test_matrix_values_reach_the_shell_only_through_pinned_bindings(
    job: str, name: str, env: dict[str, str], message: str
) -> None:
    """Each shard step binds exactly its matrix values; nothing is expanded into the script."""
    workflow = _workflow()
    _step(workflow, job, name)["env"] = env
    with pytest.raises(ValueError, match=message):
        validate_shard_workflow(workflow)


def test_live_shard_commands_expand_no_template_into_the_script() -> None:
    """The live shard and seal commands read matrix values from the environment only."""
    workflow = _workflow()
    for name in (
        "Check package types at runtime",
        "Run package shard",
        "Seal the completed package artifact",
    ):
        run = _step(workflow, "tests", name)["run"]
        assert isinstance(run, str)
        assert "${{" not in run


@pytest.mark.parametrize(
    ("job", "step"),
    [
        ("quality", "Retain certified coverage ledger"),
        ("native-windows-custody", "Retain native custody coverage ledger"),
    ],
)
@pytest.mark.parametrize("field", ["path", "name", "if-no-files-found"])
def test_coverage_ledger_upload_is_required_for_each_profile(
    job: str, step: str, field: str
) -> None:
    """Reject a redirected, shared or optional coverage artifact."""
    workflow = _workflow()
    upload = _step(workflow, job, step)
    _at(upload, "with")[field] = "ignore"
    with pytest.raises(ValueError, match="artifact|upload"):
        validate_shard_workflow(workflow)


COMBINE = "Certify combined Linux and Windows coverage"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ("floor", "mandatory shard command changed"),
        ("source", "own commit"),
        ("upload", "artifact"),
        ("download", "artifact"),
    ],
)
def test_combined_coverage_is_certified_for_the_workflow_commit(change: str, message: str) -> None:
    """The union of every ledger is held to its floor, for this commit, and retained."""
    workflow = _workflow()
    step = _step(workflow, "timing-history", COMBINE)
    if change == "floor":
        step["run"] = str(step["run"]).replace("--fail-under 100", "--fail-under 95")
    elif change == "source":
        step["env"] = {"SOURCE_SHA": "${{ github.event.before }}"}
    elif change == "upload":
        _at(_step_using(workflow, "timing-history", "upload", "combined-coverage"), "with")[
            "path"
        ] = "elsewhere"
    else:
        _at(_step_using(workflow, "timing-history", "download", "coverage-ledgers"), "with")[
            "merge-multiple"
        ] = True
    with pytest.raises(ValueError, match=message):
        validate_shard_workflow(workflow)


@pytest.mark.parametrize(
    ("path", "field", "value", "message"),
    [
        ("", "needs", ["quality"], "certified push to main"),
        ("", "if", "always()", "certified push to main"),
        ("", "permissions", {"contents": "read"}, "certified push to main"),
        ("Write the combined ledger for Codecov", "run", "true", "mandatory shard command"),
        (
            "Write the combined ledger for Codecov",
            "env",
            {"SOURCE_SHA": "${{ github.event.before }}"},
            "own commit",
        ),
        (
            "Upload the combined coverage to Codecov",
            "with",
            {"token": "${{ secrets.CODECOV_TOKEN }}"},
            "without a secret",
        ),
        ("Upload the combined coverage to Codecov", "if", "success()", "conditional"),
    ],
)
def test_codecov_gets_only_the_certified_report_of_main(
    path: str, field: str, value: object, message: str
) -> None:
    """The figure that Codecov shows is the one that CI certified, sent without a stored token."""
    workflow = _workflow()
    job = _at(workflow, "jobs.coverage-report")
    target = _step(workflow, "coverage-report", path) if path else job
    target[field] = value
    with pytest.raises(ValueError, match=message):
        validate_shard_workflow(workflow)


def _step_using(workflow: dict[str, object], job: str, action: str, path: str) -> dict[str, object]:
    """Return the one artifact step of ``job`` whose path starts with ``path``."""
    steps = cast(list[dict[str, object]], _at(workflow, "jobs." + job)["steps"])
    (found,) = (
        step
        for step in steps
        if str(step.get("uses", "")).startswith(f"actions/{action}-artifact@")
        and str(cast(dict[str, object], step["with"]).get("path", "")).startswith(path)
    )
    return found


def test_native_custody_requires_parallel_branch_measurement() -> None:
    """Every separate native pytest invocation must record its branch data."""
    workflow = _workflow()
    step = _step(workflow, "native-windows-custody", "Exercise native Windows custody boundaries")
    step["run"] = str(step["run"]).replace(" --branch", "")
    with pytest.raises(ValueError, match="mandatory shard command"):
        validate_shard_workflow(workflow)
