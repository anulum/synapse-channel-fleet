# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — complete package shard workflow contract
"""Validate complete matrix membership, immutable inputs and unchanged coverage gates."""

from __future__ import annotations

from collections.abc import Mapping
from typing import cast

PYTHONS = ["3.11", "3.12", "3.13", "3.14", "3.15"]
NATIVE_LANE = "windows-3.15"
REQUIRED_NATIVE_GROUPS = {
    "tests/test_cli_without_posix_locks.py",
    "tests/test_journal_checkpoint_platforms.py",
    "tests/test_journal_lock_platforms.py",
    "tests/test_journal_retention_plan_platforms.py",
    "tests/test_licence_portable_inputs.py",
    "tests/test_native_windows_refusals_platforms.py",
    "tests/test_maintenance_preview_platforms.py tests/test_maintenance_live_platforms.py",
    "tests/test_otel_receipt_platforms.py",
    "tests/test_otel_receipt_pressure_platforms.py",
    "tests/test_safe_input_name_platforms.py",
}
TOOL_TESTS = [
    "build_provenance_input",
    "check_action_pins",
    "check_ci_contract",
    "complexity_budget",
    "check_commit_trailers",
    "check_licence_boundary",
    "check_private_access",
    "hook_python",
    "repack_sdist",
    "ci_shard_schedule",
    "ci_shard_native",
    "ci_shard_plan",
    "pytest_shard",
    "ci_shard_artifacts",
    "ci_shard_workflow",
    "ci_timing_snapshot",
    "check_docs_accessibility",
    "install_osv_scanner",
    "check_api_breaks",
    "generate_llms_txt",
    "check_scan_evidence",
    "preflight",
    "mutation_gate",
    "fuzz_fleet_inputs",
    "github_actions_history_audit",
    "ci_coverage_ledger",
    "check_docstring_budget",
    "check_test_time_limits",
    "check_number_reads",
    "check_changelog_fragments",
    "check_lean_axioms",
    "finish_release_sbom",
    "build_release_vex",
    "build_release_cle",
    "build_release_csaf",
    "docs_release_archive",
]
ORDER_PLUGIN_STEP = "Install the hash-locked pytest-randomly plugin"
ORDER_PLUGIN_COMMAND = (
    "set -euo pipefail\n"
    "printf 'Pytest order seed %s\\n' \"$GITHUB_RUN_NUMBER\"\n"
    "for attempt in 1 2 3; do\n"
    "  if python -m pip install --disable-pip-version-check "
    "--require-hashes --only-binary=:all: --no-deps "
    "-r .github/requirements/requirements-random-order.txt; then\n"
    "    exit 0\n"
    "  fi\n"
    '  if [ "$attempt" -eq 3 ]; then\n'
    "    exit 1\n"
    "  fi\n"
    '  sleep "$((attempt * 5))"\n'
    "done"
)
SHARD_SELECTION = '--ci-shard-index="$SHARD_INDEX" --ci-shard-count="$SHARD_COUNT" '
SHARD_ORDER = (
    '--ci-shard-plan="shard-plan/$PYTHON_PROFILE.json" '
    '--randomly-seed="$GITHUB_RUN_NUMBER" --randomly-dont-reset-seed '
)
SHARD_WARNINGS = "-W error::ResourceWarning -W error::pytest.PytestUnraisableExceptionWarning"
TYPECHECK_STEP = "Check package types at runtime"
TYPECHECK_COMMAND = (
    "set -euo pipefail\n"
    'if [[ "$PYTHON_PROFILE" == "3.15" ]]; then\n'
    "  python -m pytest -p tools.pytest_shard "
    + SHARD_SELECTION
    + "--ci-shard-output=typeguard-report.json "
    + SHARD_ORDER
    + "--junitxml=typeguard-junit.xml -o junit_family=xunit1 -o junit_duration_report=total "
    "--typeguard-packages=synapse_fleet --typeguard-collection-check-strategy=ALL_ITEMS --no-cov "
    "-W error::typeguard.InstrumentationWarning " + SHARD_WARNINGS + "\n"
    "fi\n"
)
SHARD_COMMAND = (
    "python -m pytest -p tools.pytest_shard "
    + SHARD_SELECTION
    + "--ci-shard-output=ci-report.json "
    + SHARD_ORDER
    + "--junitxml=junit.xml -o junit_family=xunit1 -o junit_duration_report=total "
    "--cov --cov-fail-under=0 " + SHARD_WARNINGS
)
PACK_COMMAND = (
    "python tools/ci_shard_artifacts.py pack --manifest ci-report.json "
    '--data .coverage --plan "shard-plan/$PYTHON_PROFILE.json" '
    "--junit junit.xml --output ci-artifact"
)
VERIFY_COMMAND = (
    "python tools/ci_shard_artifacts.py verify --root ci-shards "
    '--source "$SOURCE_SHA" --run "$RUN_ID" --attempt "$RUN_ATTEMPT" '
    '--python "$PYTHON_PROFILE" --count "$SHARD_COUNT" --config pyproject.toml '
    '--plan "shard-plan/$PYTHON_PROFILE.json" --output ci-complete --fail-under 95.71'
)
GATE_COMMAND = 'set -euo pipefail\ntest "$TEST_RESULT" = success\ntest "$CHECK_RESULT" = success'
CI_CHECK_STEP = "Require the complete Fleet CI workflow"
CI_CHECK_COMMAND = 'test "$TIMING_HISTORY_RESULT" = success'
LOOKUP_STEP = "Choose package timing cache key"
CACHE_STEP = "Restore package timing history"
SNAPSHOT_STEP = "Select package timing snapshot"
LOOKUP_ENV = {
    "TIMING_HISTORY": "${{ inputs.timing_history }}",
    "MEASUREMENT_SHA": "${{ inputs.measurement_sha }}",
    "WARM_RUN_ATTEMPT": "${{ inputs.warm_run_attempt }}",
    "WARM_SHA256": "${{ inputs.warm_sha256 }}",
}
SNAPSHOT_ENV = {
    "TIMING_HISTORY": LOOKUP_ENV["TIMING_HISTORY"],
    "WARM_SHA256": LOOKUP_ENV["WARM_SHA256"],
    "TIMING_CACHE_KEY": "${{ steps.timing_lookup.outputs.key }}",
    "TIMING_CACHE_PRIMARY_KEY": "${{ steps.timing_cache.outputs.cache-primary-key }}",
    "TIMING_CACHE_MATCHED_KEY": "${{ steps.timing_cache.outputs.cache-matched-key }}",
    "TIMING_CACHE_HIT": "${{ steps.timing_cache.outputs.cache-hit }}",
}
TIMING_CONCURRENCY_GROUP = (
    "fleet-${{ github.workflow }}-${{ github.ref }}"
    "${{ github.event_name == 'workflow_dispatch' "
    "&& format('-timing-measurement-{0}', github.run_id) || '' }}"
)
PLANNING_COMMAND = (
    '"$planner" -m pytest -p tools.pytest_shard --collect-only -qq '
    '--ci-shard-count="$PACKAGE_SHARDS" --ci-shard-plan="shard-plan/3.${version:1}.json" '
    "--ci-shard-timings=timing-cache/timings.json "
    "-W error::ResourceWarning -W error::pytest.PytestUnraisableExceptionWarning"
)
NATIVE_PLAN_COMMAND = (
    '"$PYTHON315" -m tools.ci_shard_native plan --package shard-plan/3.15.json '
    "--timings timing-cache/timings.json --output shard-plan/native-windows.json"
)
NATIVE_RUN_COMMAND = (
    "set -euo pipefail\n"
    "python -m tools.ci_shard_native prepare --plan shard-plan/native-windows.json "
    "--config pyproject.toml --output native-results\n"
    'while IFS= read -r arguments; do\n    mapfile -t batch_args < "$arguments"\n'
    '    python -m coverage run --branch --parallel-mode "${batch_args[@]}"\n'
    "done < native-results/arguments.txt\n"
    "python -m tools.ci_shard_native verify --plan shard-plan/native-windows.json "
    "--config pyproject.toml --output native-results"
)
PLAN_NAME = "fleet-shard-plan-${{ github.sha }}-${{ github.run_attempt }}"
PLAN_COUNT = "${{ needs.timings.outputs.count }}"
PYTHON_PROFILE = "${{ matrix.python-version }}"
# Matrix values reach the shell through the environment, never by template expansion
# into the script, and each step binds exactly these names.
SHARD_ENV = {
    "SHARD_COUNT": PLAN_COUNT,
    "SHARD_INDEX": "${{ matrix.shard }}",
    "PYTHON_PROFILE": PYTHON_PROFILE,
}
STEP_ENV = {
    "Install hash-locked dependencies": {"PYTHON_PROFILE": PYTHON_PROFILE},
    TYPECHECK_STEP: SHARD_ENV,
    "Run package shard": SHARD_ENV,
    "Seal the completed package artifact": {"PYTHON_PROFILE": PYTHON_PROFILE},
}
CACHE_PATH = "timing-cache/timings.json"
CACHE_PREFIX = "fleet-ci-junit-v1-main-"
CACHE_SUFFIX = "${{ github.run_id }}-${{ github.run_attempt }}"
CACHE_SCOPE = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
SHARD_NAME = (
    "fleet-shard-${{ github.sha }}-${{ github.run_attempt }}-"
    "${{ matrix.python-version }}-${{ matrix.shard }}"
)
LEDGER_NAME = (
    "fleet-coverage-${{ github.sha }}-${{ github.run_id }}-${{ github.run_attempt }}-"
    "${{ matrix.python-version }}"
)
PROFILE_NAME = (
    "fleet-timing-profile-${{ github.sha }}-${{ github.run_attempt }}-${{ matrix.python-version }}"
)
COMBINED_FLOOR = "100"
"""Combined Linux and native Windows coverage floor; it only ever rises."""
COMBINE_COMMAND = (
    "python -m tools.ci_coverage_ledger combine --root coverage-ledgers "
    '--source "$SOURCE_SHA" --python ' + " ".join(PYTHONS) + " "
    "--fail-under " + COMBINED_FLOOR + " --output combined-coverage/coverage-ledger.json"
)
COMBINED_NAME = (
    "fleet-combined-coverage-${{ github.sha }}-${{ github.run_id }}-${{ github.run_attempt }}"
)
CODECOV_STEP = "Write the combined ledger for Codecov"
CODECOV_COMMAND = (
    "python -m tools.ci_coverage_ledger codecov --ledger combined-coverage/coverage-ledger.json "
    '--source "$SOURCE_SHA" --output codecov.json'
)
UPLOAD_STEP = "Upload the combined coverage to Codecov"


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
        expected["shard"] = "${{ fromJSON(needs.timings.outputs.indices) }}"
        if strategy.get("max-parallel") != 8:
            raise ValueError("package worker concurrency must remain bounded")
    if matrix != expected or strategy.get("fail-fast") is not False:
        raise ValueError("complete interpreter/shard matrix changed")


def _cache(jobs: Mapping[str, object]) -> None:
    entries: list[tuple[str, str, Mapping[str, object]]] = []
    for job, value in jobs.items():
        for step in _steps(_mapping(value)):
            uses = step.get("uses")
            if isinstance(uses, str) and uses.startswith(("actions/cache@", "actions/cache/")):
                entries.append((job, uses.partition("@")[0], step))
    expected = [("timing-history", "actions/cache/save"), ("timings", "actions/cache/restore")]
    if sorted((job, action) for job, action, _ in entries) != expected:
        raise ValueError("timing cache must be restored by the planner and saved by history")
    writer, reader = (step for _, _, step in sorted(entries, key=lambda entry: entry[0]))
    if reader.get("id") != "timing_cache" or reader.get("with") != {
        "path": CACHE_PATH,
        "key": SNAPSHOT_ENV["TIMING_CACHE_KEY"],
        "restore-keys": "${{ steps.timing_lookup.outputs.restore_prefix }}",
    }:
        raise ValueError("timing cache must use the selected key and restore prefix")
    if writer.get("if") != CACHE_SCOPE or writer.get("with") != {
        "path": CACHE_PATH,
        "key": CACHE_PREFIX + CACHE_SUFFIX,
    }:
        raise ValueError("timing cache may only save unique successful main attempts")


def _validate_timing_measurement(
    workflow: Mapping[str, object], planner: Mapping[str, object]
) -> None:
    triggers = _mapping(workflow.get("on"))
    dispatch = _mapping(triggers.get("workflow_dispatch"))
    inputs = _mapping(dispatch.get("inputs"))
    mode = _mapping(inputs.get("timing_history"))
    source = _mapping(inputs.get("measurement_sha"))
    if (
        mode.get("type") != "choice"
        or mode.get("required") is not True
        or mode.get("options") != ["cold", "warm"]
        or source.get("type") != "string"
        or source.get("required") is not True
        or any(
            _mapping(inputs.get(name)).get("type") != "string"
            for name in ("warm_run_attempt", "warm_sha256")
        )
    ):
        raise ValueError("timing measurements require cold and pinned warm inputs")
    if _mapping(workflow.get("concurrency")).get("group") != TIMING_CONCURRENCY_GROUP:
        raise ValueError("timing measurements require a separate concurrency group")
    lookup = _step(planner, LOOKUP_STEP)
    snapshot = _step(planner, SNAPSHOT_STEP)
    if lookup.get("id") != "timing_lookup":
        raise ValueError("timing cache lookup must publish the selected input")
    for step, command, env in (
        (lookup, "request", LOOKUP_ENV),
        (snapshot, "select", SNAPSHOT_ENV),
    ):
        if (
            step.get("shell") != "bash"
            or step.get("env") != env
            or _normal(step.get("run")) != f"bash tools/ci_timing_snapshot.sh {command}"
        ):
            raise ValueError("timing snapshot commands and cache receipts must remain bound")


def _validate_coverage_report(report: Mapping[str, object]) -> None:
    """Require that Codecov gets the certified ledger of a push to main and no secret."""
    if (
        report.get("needs") != ["timing-history"]
        or report.get("if") != CACHE_SCOPE
        or report.get("permissions") != {"contents": "read", "id-token": "write"}
    ):
        raise ValueError("the coverage report belongs to a certified push to main")
    _artifact(report, "download", COMBINED_NAME, "combined-coverage")
    _command(report, CODECOV_STEP, CODECOV_COMMAND)
    if _step(report, CODECOV_STEP).get("env") != {"SOURCE_SHA": "${{ github.sha }}"}:
        raise ValueError("the coverage report must name the workflow's own commit")
    if _step(report, UPLOAD_STEP).get("with") != {
        "use_oidc": True,
        "files": "./codecov.json",
        "disable_search": True,
        "fail_ci_if_error": False,
    }:
        raise ValueError("Codecov must get the one certified report, by OIDC and without a secret")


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
        "ci-gate",
        "timings",
        "tests",
        "checks",
        "quality",
        "timing-history",
        "coverage-report",
        "native-windows-custody",
    }:
        raise ValueError("complete CI job ownership changed")
    if _mapping(jobs["ci-gate"]) != {
        "name": "ci",
        "runs-on": "ubuntu-latest",
        "timeout-minutes": 30,
        "needs": ["timing-history"],
        "if": "always()",
        "permissions": {},
        "steps": [
            {
                "name": CI_CHECK_STEP,
                "env": {"TIMING_HISTORY_RESULT": "${{ needs.timing-history.result }}"},
                "run": CI_CHECK_COMMAND,
            }
        ],
    }:
        raise ValueError("the required ci check must always report the terminal workflow result")
    planner = _mapping(jobs["timings"])
    planning = _step(planner, "Plan every package lane before any tests run")
    _validate_timing_measurement(workflow, planner)
    timing_steps = [
        _step(planner, LOOKUP_STEP),
        _step(planner, CACHE_STEP),
        _step(planner, SNAPSHOT_STEP),
        planning,
    ]
    if [step for step in _steps(planner) if step in timing_steps] != timing_steps:
        raise ValueError("package timing jobs must choose, restore, select and plan in order")
    if (
        planner.get("outputs")
        != {
            "indices": "${{ steps.plan.outputs.indices }}",
            "count": "${{ steps.plan.outputs.count }}",
        }
        or planning.get("id") != "plan"
    ):
        raise ValueError("package matrix must use the shared planner outputs")
    run = _normal(planning.get("run"))
    if _normal(PLANNING_COMMAND) not in run:
        raise ValueError("package planner must discover and schedule real pytest modules")
    native_selectors = _mapping(planning.get("env")).get("NATIVE_CUSTODY")
    if (
        _normal(NATIVE_PLAN_COMMAND) not in run
        or not isinstance(native_selectors, str)
        or not REQUIRED_NATIVE_GROUPS.issubset(native_selectors.splitlines())
    ):
        raise ValueError("planner must record the native custody selections")
    _cache(jobs)
    tests, checks, quality = (_mapping(jobs[name]) for name in ("tests", "checks", "quality"))
    _matrix(tests, shards=True)
    _matrix(checks)
    _matrix(quality)
    native = _mapping(jobs["native-windows-custody"])
    if any(job.get("needs") != ["timings"] for job in (tests, checks, native)) or quality.get(
        "needs"
    ) != ["timings", "tests", "checks"]:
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
    for name, env in STEP_ENV.items():
        if _step(tests, name).get("env") != env:
            raise ValueError(f"shard step environment changed: {name}")
    _command(
        tests,
        "Install hash-locked dependencies",
        'bash tools/install_package_test_dependencies.sh "$PYTHON_PROFILE"',
    )
    _command(tests, ORDER_PLUGIN_STEP, ORDER_PLUGIN_COMMAND)
    _command(tests, TYPECHECK_STEP, TYPECHECK_COMMAND)
    _command(tests, "Run package shard", SHARD_COMMAND)
    _command(tests, "Seal the completed package artifact", PACK_COMMAND)
    names = [step.get("name") for step in _steps(tests)]
    positions = [
        names.index(name) for name in (ORDER_PLUGIN_STEP, TYPECHECK_STEP, "Run package shard")
    ]
    if positions != sorted(positions):
        raise ValueError("runtime type checks must precede coverage measurement")
    _command(quality, "Certify complete package coverage", VERIFY_COMMAND)
    _command(native, "Exercise native Windows custody boundaries", NATIVE_RUN_COMMAND)
    for job, name in (
        (tests, "Run package shard"),
        (quality, "Certify complete package coverage"),
    ):
        if _mapping(_step(job, name).get("env")).get("SHARD_COUNT") != PLAN_COUNT:
            raise ValueError("package execution and aggregation must use the planned count")
    tool_command = (
        'export COVERAGE_FILE="${RUNNER_TEMP}/fleet-ci-tools.coverage" python -m pytest -q '
        + " ".join(f"tests/test_{name}.py" for name in TOOL_TESTS)
        + " --cov=tools --cov-branch --cov-fail-under=100"
    )
    _command(checks, "CI tool tests with complete line and branch coverage", tool_command)
    _artifact(planner, "upload", PLAN_NAME, "shard-plan/")
    for job in (tests, quality, native):
        _artifact(job, "download", PLAN_NAME, "shard-plan")
    _artifact(tests, "upload", SHARD_NAME, "ci-artifact/")
    _artifact(quality, "download", SHARD_NAME.replace("${{ matrix.shard }}", "*"), "ci-shards")
    _artifact(quality, "upload", LEDGER_NAME, "ci-complete/coverage-ledger.json")
    _artifact(quality, "upload", PROFILE_NAME, "ci-complete/timings.json")
    _artifact(
        native,
        "upload",
        PROFILE_NAME.replace("${{ matrix.python-version }}", NATIVE_LANE),
        "native-results/timings.json",
    )
    _artifact(
        native,
        "upload",
        LEDGER_NAME.replace("${{ matrix.python-version }}", NATIVE_LANE),
        "native-results/native-coverage-ledger.json",
    )
    history = _mapping(jobs["timing-history"])
    if history.get("needs") != ["quality", "native-windows-custody"] or "if" in history:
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
        "mkdir -p timing-cache\n"
        "python -m tools.ci_shard_schedule merge --root timing-profiles "
        "--python " + " ".join([*PYTHONS, NATIVE_LANE]) + " --output " + CACHE_PATH,
    )
    _artifact(history, "upload", "fleet-shard-timings", CACHE_PATH)
    _artifact(
        history,
        "download",
        LEDGER_NAME.replace("${{ matrix.python-version }}", "*"),
        "coverage-ledgers",
    )
    _command(history, "Certify combined Linux and Windows coverage", COMBINE_COMMAND)
    if _mapping(_step(history, "Certify combined Linux and Windows coverage").get("env")) != {
        "SOURCE_SHA": "${{ github.sha }}"
    }:
        raise ValueError("combined coverage must certify the workflow's own commit")
    _artifact(history, "upload", COMBINED_NAME, "combined-coverage/coverage-ledger.json")
    _validate_coverage_report(_mapping(jobs["coverage-report"]))
