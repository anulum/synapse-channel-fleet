# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — complete package shard workflow contract
"""Validate complete matrix membership, immutable inputs and unchanged coverage gates."""

from __future__ import annotations

from collections.abc import Mapping
from typing import cast

PYTHONS = ["3.11", "3.12", "3.13"]
TOOL_TESTS = [
    "build_provenance_input",
    "check_action_pins",
    "check_ci_contract",
    "check_commit_trailers",
    "check_licence_boundary",
    "check_private_access",
    "hook_python",
    "repack_sdist",
    "ci_shard_schedule",
    "pytest_shard",
    "ci_shard_artifacts",
    "ci_shard_workflow",
]
SHARD_COMMAND = (
    "python -m pytest -p tools.pytest_shard "
    "--ci-shard-index=${{ matrix.shard }} --ci-shard-count=2 "
    "--ci-shard-output=ci-report.json --ci-shard-timings=timing-input/timings.json "
    "--cov --cov-fail-under=0 "
    "-W error::ResourceWarning -W error::pytest.PytestUnraisableExceptionWarning"
)
PACK_COMMAND = (
    "python tools/ci_shard_artifacts.py pack --manifest ci-report.json "
    "--data .coverage --timings timing-input/timings.json --output ci-artifact"
)
VERIFY_COMMAND = (
    "python tools/ci_shard_artifacts.py verify --root ci-shards "
    '--source "$SOURCE_SHA" --run "$RUN_ID" --attempt "$RUN_ATTEMPT" '
    '--python "$PYTHON_PROFILE" --count 2 --config pyproject.toml '
    "--timings timing-input/timings.json --output ci-complete --fail-under 93.97"
)
GATE_COMMAND = 'set -euo pipefail\ntest "$TEST_RESULT" = success\ntest "$CHECK_RESULT" = success'
HISTORY_LOOKUP = (
    'previous="$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/ci.yml/'
    "runs?branch=main&event=push&status=success&per_page=1\" --jq '.workflow"
    "_runs[0].id // empty')\""
)
INPUT_NAME = "fleet-timing-input-${{ github.sha }}-${{ github.run_attempt }}"
SHARD_NAME = (
    "fleet-shard-${{ github.sha }}-${{ github.run_attempt }}-"
    "${{ matrix.python-version }}-${{ matrix.shard }}"
)
PROFILE_NAME = (
    "fleet-timing-profile-${{ github.sha }}-${{ github.run_attempt }}-${{ matrix.python-version }}"
)


def _mapping(raw: object) -> Mapping[str, object]:
    if not isinstance(raw, Mapping) or not all(isinstance(key, str) for key in raw):
        raise ValueError("shard workflow requires an explicit mapping")
    return cast("Mapping[str, object]", raw)


def _steps(job: Mapping[str, object]) -> list[Mapping[str, object]]:
    raw = job.get("steps")
    if not isinstance(raw, list):
        raise ValueError("shard job requires explicit steps")
    return [_mapping(step) for step in raw]


def _step(job: Mapping[str, object], name: str) -> Mapping[str, object]:
    found = [step for step in _steps(job) if step.get("name") == name]
    if len(found) != 1 or "if" in found[0]:
        raise ValueError(f"missing or conditional mandatory step: {name}")
    return found[0]


def _normal(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("shard command must be text")
    return " ".join(value.replace("\\\n", " ").split())


def _command(job: Mapping[str, object], name: str, expected: str) -> None:
    if _normal(_step(job, name).get("run")) != _normal(expected):
        raise ValueError(f"mandatory shard command changed: {name}")


def _artifact(job: Mapping[str, object], action: str, name: str, path: str) -> None:
    matches = []
    for step in _steps(job):
        uses = step.get("uses")
        if isinstance(uses, str) and uses.startswith("actions/" + action + "-artifact@"):
            options = _mapping(step.get("with"))
            key = "pattern" if action == "download" and name.endswith("*") else "name"
            if options.get(key) == name:
                matches.append((step, options))
    if len(matches) != 1:
        raise ValueError("missing or duplicate immutable shard artifact transfer")
    step, options = matches[0]
    if "if" in step or options.get("path") != path:
        raise ValueError("conditional or redirected shard artifact transfer")
    if action == "upload" and options.get("if-no-files-found") != "error":
        raise ValueError("artifact publication must refuse absent files")
    if action == "download" and name.endswith("*") and options.get("merge-multiple") is not False:
        raise ValueError("indexed artifact directories must remain distinct")


def _matrix(job: Mapping[str, object], *, shards: bool = False) -> None:
    strategy = _mapping(job.get("strategy"))
    matrix = _mapping(strategy.get("matrix"))
    expected: dict[str, object] = {"python-version": PYTHONS}
    if shards:
        expected["shard"] = [0, 1]
        indices = matrix.get("shard")
        if not isinstance(indices, list) or any(type(index) is not int for index in indices):
            raise ValueError("shard indices must be integers")
        if strategy.get("max-parallel") != 8:
            raise ValueError("package worker concurrency must remain bounded")
    if matrix != expected or strategy.get("fail-fast") is not False:
        raise ValueError("complete interpreter/shard matrix changed")


def validate_shard_workflow(workflow: Mapping[str, object]) -> None:
    """Require complete package workers and original per-interpreter quality gates.

    Parameters
    ----------
    workflow : mapping of str to object
        Parsed maintained Fleet CI workflow.

    Raises
    ------
    ValueError
        If any mandatory interpreter, command, artifact, prerequisite or gate changes.
    """
    jobs = _mapping(workflow.get("jobs"))
    if set(jobs) != {
        "timings",
        "tests",
        "checks",
        "quality",
        "timing-history",
        "native-windows-custody",
    }:
        raise ValueError("complete CI job ownership changed")
    reader = _step(
        _mapping(jobs["timings"]), "Select one immutable timing input for the complete matrix"
    )
    lookup = reader.get("run")
    if not isinstance(lookup, str) or HISTORY_LOOKUP not in {
        line.strip() for line in lookup.splitlines()
    }:
        raise ValueError("timing history must come from a successful main push")
    tests, checks, quality = (_mapping(jobs[name]) for name in ("tests", "checks", "quality"))
    _matrix(tests, shards=True)
    _matrix(checks)
    _matrix(quality)
    if tests.get("needs") != ["timings"] or quality.get("needs") != ["tests", "checks"]:
        raise ValueError("mandatory shard or tool prerequisite removed")
    if quality.get("if") != "always()":
        raise ValueError("quality aggregate must always report")
    gate = _step(quality, "Require every package and tool job")
    if _steps(quality)[0] != gate or _normal(gate.get("run")) != _normal(GATE_COMMAND):
        raise ValueError("aggregate must first require every mandatory result")
    if gate.get("env") != {
        "TEST_RESULT": "${{ needs.tests.result }}",
        "CHECK_RESULT": "${{ needs.checks.result }}",
    }:
        raise ValueError("aggregate result bindings changed")
    _command(tests, "Run package shard", SHARD_COMMAND)
    _command(tests, "Seal the completed package artifact", PACK_COMMAND)
    _command(quality, "Certify complete package coverage", VERIFY_COMMAND)
    tool_command = (
        'export COVERAGE_FILE="${RUNNER_TEMP}/fleet-ci-tools.coverage" python -m pytest -q '
        + " ".join(f"tests/test_{name}.py" for name in TOOL_TESTS)
        + " --cov=tools --cov-branch --cov-fail-under=100"
    )
    _command(checks, "CI tool tests with complete line and branch coverage", tool_command)
    _artifact(_mapping(jobs["timings"]), "upload", INPUT_NAME, "timing-input/timings.json")
    for job in (tests, quality):
        _artifact(job, "download", INPUT_NAME, "timing-input")
    _artifact(tests, "upload", SHARD_NAME, "ci-artifact/")
    _artifact(quality, "download", SHARD_NAME.replace("${{ matrix.shard }}", "*"), "ci-shards")
    _artifact(quality, "upload", PROFILE_NAME, "ci-complete/timings.json")
    history = _mapping(jobs["timing-history"])
    if history.get("needs") != ["quality"] or "if" in history:
        raise ValueError("timing history requires every successful aggregate")
    _artifact(
        history,
        "download",
        PROFILE_NAME.replace("${{ matrix.python-version }}", "*"),
        "timing-profiles",
    )
    _command(
        history,
        "Merge all qualified interpreter observations",
        "python -m tools.ci_shard_schedule merge --root timing-profiles "
        "--python " + " ".join(PYTHONS) + " --output timings.json",
    )
    _artifact(history, "upload", "fleet-shard-timings", "timings.json")
