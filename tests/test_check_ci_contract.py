# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — workflow contract tests
"""Reject unsafe workflow structure, dependency commands and missing domain gates."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from tools import check_ci_contract as TOOL

ROOT = Path(__file__).parents[1]
CIContractError = TOOL.CIContractError
validate_ci_contract = TOOL.validate_ci_contract
CODEQL_EVENTS = "      security-events: write  # upload the results to code scanning while public\n"
CODEQL_ACTIONS = (
    "      actions: read  # while private, the analysis step reads its own workflow run\n"
)
SCORECARD_EVENTS = "      security-events: write  # upload the Scorecard SARIF to code scanning\n"
SCANNERS = '"$RUNNER_TEMP/workflow-scanners'


def _workflow_copy(tmp_path: Path) -> Path:
    target = tmp_path / "repo"
    shutil.copytree(ROOT / ".github" / "workflows", target / ".github" / "workflows")
    shutil.copytree(ROOT / ".clusterfuzzlite", target / ".clusterfuzzlite")
    return target


def _replace(root: Path, filename: str, old: str, new: str) -> None:
    path = root / ".github" / "workflows" / filename
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def test_live_workflows_satisfy_the_ci_contract() -> None:
    """Accept the actual maintained workflows under the production contract."""
    validate_ci_contract(ROOT)


def _named_files(text: str) -> set[str]:
    """Return the files below ``tests`` and ``tools`` that a workflow names, braces expanded."""
    places = re.findall(r"\b((?:tests|tools)/[\w./-]*)(?:\{([\w,-]+)\}([\w.]*))?", text)
    names = {f"{start}{one}{end}" for start, inner, end in places for one in inner.split(",")}
    return {name for name in names if Path(name).suffix in {".py", ".sh", ".toml", ".txt"}}


def test_workflows_name_only_files_that_exist() -> None:
    """A deleted test or tool must not stay in a command, where only the hosted run finds it."""
    assert _named_files("mypy tests/test_{one,two}.py tools/*.py tools/run.sh") == {
        "tests/test_one.py",
        "tests/test_two.py",
        "tools/run.sh",
    }
    named = {
        name
        for workflow in (ROOT / ".github" / "workflows").glob("*.yml")
        for name in _named_files(workflow.read_text(encoding="utf-8"))
    }
    assert len(named) > 50
    assert sorted(name for name in named if not (ROOT / name).is_file()) == []


def test_contract_rejects_mutable_action_and_missing_hash_gate(tmp_path: Path) -> None:
    """Refuse floating actions and dependency installation without locked hashes."""
    root = _workflow_copy(tmp_path)
    _replace(
        root,
        "ci.yml",
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "actions/checkout@v7",
    )
    with pytest.raises(CIContractError, match="immutable"):
        validate_ci_contract(root)

    root = _workflow_copy(tmp_path / "second")
    ci = root / ".github" / "workflows" / "ci.yml"
    install = "-r .github/requirements/requirements-test.txt"
    text = ci.read_text(encoding="utf-8")
    assert f"--require-hashes {install}" in text
    ci.write_text(text.replace(f"--require-hashes {install}", install), encoding="utf-8")
    with pytest.raises(CIContractError, match="dependency installs must use --require-hashes"):
        validate_ci_contract(root)


def test_contract_rejects_duplicate_keys_and_public_delivery(tmp_path: Path) -> None:
    """Reject ambiguous YAML mappings and unauthorised package-publication commands."""
    root = _workflow_copy(tmp_path)
    codeql = root / ".github" / "workflows" / "codeql.yml"
    codeql.write_text(
        codeql.read_text(encoding="utf-8").replace(
            "permissions: {}\n",
            "permissions: {}\npermissions: {}\n",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(CIContractError, match="duplicate YAML key"):
        validate_ci_contract(root)

    root = _workflow_copy(tmp_path / "second")
    supply = root / ".github" / "workflows" / "sbom.yml"
    supply.write_text(
        supply.read_text(encoding="utf-8") + "\n# twine upload dist/*\n",
        encoding="utf-8",
    )
    with pytest.raises(CIContractError, match="forbidden"):
        validate_ci_contract(root)


@pytest.mark.parametrize(
    ("filename", "old", "new", "message"),
    [
        (
            "ci.yml",
            "python -m tools.check_complexity_budget --baseline HEAD^",
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            'bash tools/run_vulture_report.sh "$RUNNER_TEMP/vulture-report"',
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            "PYTHONPATH=src lint-imports --no-cache --no-logo .importlinter",
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            "deptry src",
            "true",
            "missing required command",
        ),
        (
            "pre-commit.yml",
            "for hook in yamllint markdownlint taplo vale;",
            "for hook in yamllint vale;",
            "missing required command",
        ),
        (
            "pre-commit.yml",
            "for hook in yamllint markdownlint taplo vale;",
            "for hook in yamllint markdownlint taplo;",
            "missing required command",
        ),
        (
            "security-audit.yml",
            "tools/record_scan.sh pip-audit-requirements-config-lint",
            "tools/record_scan.sh pip-audit-other",
            "missing required command",
        ),
        (
            "ci.yml",
            "--output ci-complete --fail-under 95.71",
            "--output ci-complete --fail-under 92",
            "missing required command",
        ),
        (
            "ci.yml",
            "--output ci-complete --fail-under 95.71",
            "--output ci-complete --fail-under 95.70",
            "missing required command",
        ),
        (
            "ci.yml",
            "--cov=tools --cov-branch --cov-fail-under=100",
            "--cov=tools --cov-branch --cov-fail-under=99",
            "missing required command",
        ),
        (
            "ci.yml",
            "mypy --strict tests/test_proxy_deployment.py",
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            "mypy --strict tests/test_licence_portable_inputs.py",
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            "mypy --strict tests/test_journal_checkpoint_platforms.py "
            "tests/checkpoint_permission_support.py",
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            "            tests/test_journal_checkpoint_platforms.py\n",
            "            tests/test_unqualified.py\n",
            "native custody selections",
        ),
        (
            "ci.yml",
            "            tests/test_licence_portable_inputs.py\n",
            "            tests/test_unqualified.py\n",
            "native custody selections",
        ),
        ("ci.yml", "-W error::ResourceWarning", "", "package planner must discover"),
        (
            "codeql.yml",
            "upload: ${{ steps.visibility.outputs.private == 'false' && 'always' || 'never' }}",
            "upload: never",
            "missing required command",
        ),
        (
            "codeql.yml",
            "upload-database: ${{ steps.visibility.outputs.private == 'false' }}",
            "upload-database: true",
            "missing required command",
        ),
        (
            "codeql.yml",
            "jq -s '[.[].runs[].results[]?] | length'",
            "echo 0",
            "missing required command",
        ),
        ("codeql.yml", 'test "${findings}" -eq 0', "true", "missing required command"),
        (
            "codeql.yml",
            "\"${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}\" | jq -r '.private'",
            "true",
            "missing required command",
        ),
        (
            "codeql.yml",
            "if: ${{ steps.visibility.outputs.private != 'false' }}",
            "if: ${{ github.event.repository.private }}",
            "missing required command",
        ),
        (
            "ci.yml",
            "            tests/test_otel_receipt_pressure_platforms.py\n",
            "            tests/test_unqualified.py\n",
            "native custody selections",
        ),
        (
            "ci.yml",
            "            tests/test_otel_receipt_platforms.py\n",
            "            tests/test_unqualified.py\n",
            "native custody selections",
        ),
        ("ci.yml", "tests/receipt_sharing_support.py", "", "missing required command"),
        ("ci.yml", "tests/lock_lifecycle_support.py", "", "missing required command"),
        (
            "ci.yml",
            "mypy --strict tests/test_journal_retention_plan_platforms.py",
            "",
            "missing required command",
        ),
        (
            "ci.yml",
            "            tests/test_journal_retention_plan_platforms.py\n",
            "            tests/test_unqualified.py\n",
            "native custody selections",
        ),
        ("ci.yml", "tests/maintenance_live_support.py", "", "missing required command"),
        (
            "ci.yml",
            "mypy --strict tests/test_safe_input_name_platforms.py",
            "",
            "missing required command",
        ),
        (
            "ci.yml",
            "            tests/test_safe_input_name_platforms.py\n",
            "            tests/test_unqualified.py\n",
            "native custody selections",
        ),
        (
            "ci.yml",
            'export COVERAGE_FILE="${RUNNER_TEMP}/fleet-ci-tools.coverage"',
            "",
            "missing required command",
        ),
        (
            "ci.yml",
            "            tests/test_maintenance_preview_platforms.py "
            "tests/test_maintenance_live_platforms.py\n",
            "            tests/test_unqualified.py\n",
            "native custody selections",
        ),
        (
            "ci.yml",
            "            tests/test_journal_lock_platforms.py\n",
            "            tests/test_unqualified.py\n",
            "native custody selections",
        ),
        (
            "ci.yml",
            "mypy --strict tests/test_cli_without_posix_locks.py",
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            "            tests/test_cli_without_posix_locks.py\n",
            "            tests/test_unqualified.py\n",
            "native custody selections",
        ),
        (
            "ci.yml",
            "-W error::pytest.PytestUnraisableExceptionWarning",
            "",
            "package planner must discover",
        ),
        (
            "ci.yml",
            "mypy --strict tests/test_journal_lock.py tests/test_journal_retention.py",
            "mypy --strict tests/test_journal_lock.py",
            "missing required command",
        ),
        (
            "ci.yml",
            "tests/test_spend_cli.py tests/test_spend_two_hub_evidence.py",
            "tests/test_spend_cli.py",
            "missing required command",
        ),
        (
            "ci.yml",
            "sudo apt-get install --no-install-recommends --yes strace libseccomp2",
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            (
                "docker pull python@sha256:"
                "df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"
            ),
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            "ruff check src tests tools",
            "ruff check src tests",
            "missing required command",
        ),
        (
            "ci.yml",
            '.github/pyright/node_modules/.bin/pyright --pythonpath "$(command -v python)"',
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            "npm ci --ignore-scripts --no-audit --no-fund --prefix .github/pyright",
            "npm install --prefix .github/pyright",
            "missing required command",
        ),
        (
            "ci.yml",
            (
                "mypy --strict --explicit-package-bases tools/*.py "
                "tests/test_{build_provenance_input,check_action_pins,"
                "check_ci_contract,complexity_budget,check_commit_trailers,check_licence_boundary,check_private_access,hook_python,repack_sdist,ci_shard_schedule,ci_shard_plan,ci_shard_native,pytest_shard,ci_shard_artifacts,ci_shard_workflow,ci_timing_snapshot,link_check_workflow,workflow_runner_hardening,devcontainer,docs_site,check_docs_accessibility,install_osv_scanner,check_api_breaks,generate_llms_txt,dependency_review_workflow,semgrep_policy,check_scan_evidence,preflight,mutation_gate,fuzz_fleet_inputs,github_actions_history_audit,ci_coverage_ledger,check_docstring_budget,check_test_time_limits,check_number_reads,check_changelog_fragments,check_lean_axioms,finish_release_sbom,build_release_vex,build_release_cle,build_release_csaf,docs_release_archive}.py"
            ),
            "mypy --strict --explicit-package-bases tools/*.py",
            "missing required command",
        ),
        (
            "ci.yml",
            "run: python tools/check_private_access.py --check",
            "run: python -V",
            "missing required command",
        ),
        (
            "formal.yml",
            'build-args: "--wfail"',
            'build-args: ""',
            "missing required command",
        ),
        (
            "formal.yml",
            'leanchecker-args: "FleetFormal"',
            'leanchecker-args: ""',
            "missing required command",
        ),
        (
            "formal.yml",
            "diff -u conformance.json",
            "cat conformance.json",
            "missing required command",
        ),
        (
            "security-audit.yml",
            "run: python tools/check_action_pins.py .",
            "run: python -V",
            "missing required command",
        ),
        (
            "security-audit.yml",
            (
                "GITLEAKS_ARCHIVE_SHA256: "
                "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
            ),
            "GITLEAKS_ARCHIVE_SHA256: " + "0" * 64,
            "missing required command",
        ),
        (
            "ci.yml",
            "  pull_request:\n",
            "",
            "push and pull_request",
        ),
        (
            "ci.yml",
            "cancel-in-progress: true",
            "cancel-in-progress: false",
            "cancel superseded",
        ),
        (
            "ci.yml",
            "permissions: {}\n",
            "permissions:\n  contents: read\n",
            "deny all permissions",
        ),
        (
            "ci.yml",
            "      contents: read\n",
            "      contents: write\n",
            "forbidden text",
        ),
        (
            "ci.yml",
            "      contents: read\n",
            "      contents: none\n",
            "explicit read access",
        ),
        (
            "codeql.yml",
            CODEQL_EVENTS,
            "",
            "security-events",
        ),
        (
            "codeql.yml",
            CODEQL_ACTIONS,
            CODEQL_ACTIONS + "      packages: read\n",
            "unexpected permissions",
        ),
        (
            "codeql.yml",
            CODEQL_ACTIONS,
            "",
            "actions: read",
        ),
        (
            "ci.yml",
            "for attempt in 1 2 3",
            "for attempt in 1 2",
            "bounded retry",
        ),
    ],
)
def test_contract_rejects_structural_regressions(
    tmp_path: Path,
    filename: str,
    old: str,
    new: str,
    message: str,
) -> None:
    """Reject unsafe workflow mutations, including removal of native pressure tests."""
    root = _workflow_copy(tmp_path)
    _replace(root, filename, old, new)

    with pytest.raises(CIContractError, match=message):
        validate_ci_contract(root)


def test_contract_rejects_missing_workflow_and_nonstandard_retry(tmp_path: Path) -> None:
    """Refuse absent required workflows and dependency retry contracts without bounds."""
    root = _workflow_copy(tmp_path)
    (root / ".github" / "workflows" / "codeql.yml").unlink()
    with pytest.raises(CIContractError, match="missing or unsafe"):
        validate_ci_contract(root)

    root = _workflow_copy(tmp_path / "second")
    _replace(
        root,
        "ci.yml",
        "run: bash tools/install_ci_wheel.sh python",
        "run: |\n          for attempt in 1 2 4; do echo retry; done\n"
        "          bash tools/install_ci_wheel.sh python",
    )
    with pytest.raises(CIContractError, match="non-standard retry"):
        validate_ci_contract(root)


@pytest.mark.parametrize(
    ("case", "message"),
    [
        ("invalid", "valid YAML"),
        ("empty", "one YAML mapping"),
        ("sequence", "one YAML mapping"),
        ("numeric", "non-string"),
        ("normalized", "duplicate normalized key"),
        ("complex-key", "non-scalar YAML key"),
        ("jobs", "must be a mapping"),
        ("job", "must be a mapping"),
        ("steps", "steps must be a list"),
        ("step", r"steps\[0\] must be a mapping"),
        ("history-permission", "unexpected permissions"),
        ("shard", "shard contract"),
    ],
)
def test_public_contract_rejects_malformed_workflow_shapes(
    tmp_path: Path,
    case: str,
    message: str,
) -> None:
    """Reach YAML and graph refusals through the maintained repository validator."""
    root = _workflow_copy(tmp_path)
    path = root / ".github/workflows/codeql.yml"
    text = path.read_text()
    if case in {"invalid", "empty", "sequence"}:
        text = "\n".join("# " + line for line in text.splitlines()) + "\n"
        text += {"invalid": "[", "empty": "", "sequence": "[]"}[case]
    elif case == "numeric":
        text += "\n2: value\n"
    elif case == "normalized":
        text = text.replace("on:", "yes:", 1) + "\n'on': {}\n"
    elif case == "complex-key":
        text += "\n? [a, b]\n: value\n"
    elif case == "jobs":
        text = text.replace("jobs:", "jobs: null\nignored:", 1)
    elif case == "job":
        text += "\n  malformed-job: null\n"
    elif case == "steps":
        text += "\n  malformed-job:\n    steps: bad\n"
    elif case == "step":
        text += "\n  malformed-job:\n    steps: [null]\n"
    else:
        path = root / ".github/workflows/ci.yml"
        text = path.read_text()
        if case == "history-permission":
            text = text.replace(
                "      contents: read", "      contents: read\n      actions: read", 1
            )
        else:
            text = text.replace("max-parallel: 8", "max-parallel: 7", 1)
    path.write_text(text)
    with pytest.raises(CIContractError, match=message):
        validate_ci_contract(root)


def test_cli_reports_pass_and_failure(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Expose both valid and invalid workflow verdicts through the registered tool CLI."""
    assert TOOL.main([str(ROOT)]) == 0
    assert "PASS" in capsys.readouterr().out

    root = _workflow_copy(tmp_path)
    (root / ".github" / "workflows" / "ci.yml").unlink()
    assert TOOL.main([str(root)]) == 1
    assert "FAIL" in capsys.readouterr().err


def test_registered_script_entrypoint(tmp_path: Path) -> None:
    """The actual installed-interpreter script exposes pass and fail statuses."""
    command = [sys.executable, str(ROOT / "tools/check_ci_contract.py")]
    passed = subprocess.run([*command, str(ROOT)], capture_output=True, text=True, check=False)
    assert passed.returncode == 0 and "PASS" in passed.stdout
    failed = subprocess.run([*command, str(tmp_path)], capture_output=True, text=True, check=False)
    assert failed.returncode == 1 and "FAIL" in failed.stderr


@pytest.mark.parametrize(
    ("filename", "old", "new", "message"),
    [
        (
            "codeql.yml",
            "    runs-on: ubuntu-latest\n",
            "    runs-on: [self-hosted, linux, x64]\n",
            "must not use a self-hosted",
        ),
        ("ci.yml", "runs-on: ubuntu-latest", "runs-on: self-hosted", "must not use a self-hosted"),
    ],
)
def test_contract_refuses_every_self_hosted_runner(
    tmp_path: Path, filename: str, old: str, new: str, message: str
) -> None:
    """A fork's pull request in the public repository must never reach a self-hosted runner."""
    root = _workflow_copy(tmp_path)
    _replace(root, filename, old, new)
    with pytest.raises(CIContractError, match=message):
        validate_ci_contract(root)


def test_live_codeql_job_runs_on_a_hosted_runner() -> None:
    """The maintained CodeQL job runs on a GitHub-hosted runner."""
    workflow = TOOL._load_workflow(ROOT / ".github" / "workflows" / "codeql.yml")
    jobs = TOOL._mapping(workflow.get("jobs"), "jobs")
    analyze = TOOL._mapping(jobs["analyze"], "analyze")
    assert analyze["runs-on"] == "ubuntu-latest"


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("publish_results: true", "publish_results: false", "missing required command"),
        (
            '              echo "::error::Scorecard runs only while the repository is public'
            ' (no GitHub Advanced Security)"\n              exit 1\n',
            "",
            "missing required command",
        ),
        (
            "    if: ${{ needs.visibility.outputs.private == 'false' }}\n",
            "",
            "missing required command",
        ),
        (
            "          fail_on_publish_error: true\n",
            "          fail_on_publish_error: false\n",
            "missing required command",
        ),
        (
            "          persist-credentials: false\n      # The signed score",
            "          persist-credentials: false\n"
            "      - run: echo scored\n"
            "      # The signed score",
            "must use only actions, never a run step",
        ),
        (
            "      - uses: actions/checkout@",
            "      - name: unnamed\n        with:\n          x: y\n      - uses: actions/checkout@",
            "must use only actions, never a run step",
        ),
        (
            "    permissions:\n      contents: read\n    outputs:",
            "    permissions:\n      contents: read\n      id-token: write\n    outputs:",
            "unexpected permissions",
        ),
        (
            SCORECARD_EVENTS,
            "",
            "security-events: write",
        ),
        (
            SCORECARD_EVENTS,
            SCORECARD_EVENTS + "      actions: read\n",
            "unexpected permissions",
        ),
        (
            "  workflow_dispatch:\n",
            "  pull_request:\n  workflow_dispatch:\n",
            "never on pull_request",
        ),
        ("  push:\n    branches: [main]\n", "", "never on pull_request"),
        (
            "      id-token: write  # sign the published result for api.scorecard.dev\n",
            "",
            "id-token: write",
        ),
    ],
    ids=[
        "unpublished",
        "no-gate",
        "analysis-ungated",
        "publish-error-ignored",
        "run-step-in-scoring-job",
        "step-without-action",
        "visibility-signs",
        "no-events",
        "actions",
        "pr",
        "no-push",
        "no-id-token",
    ],
)
def test_contract_holds_scorecard_to_the_default_branch_and_a_published_score(
    tmp_path: Path, old: str, new: str, message: str
) -> None:
    """Scorecard rates the default branch, stops if the repository is private, and publishes."""
    root = _workflow_copy(tmp_path)
    _replace(root, "scorecard.yml", old, new)

    with pytest.raises(CIContractError, match=message):
        validate_ci_contract(root)


def test_contract_holds_the_scorecard_action_to_one_job(tmp_path: Path) -> None:
    """Refuse a second job that runs the Scorecard action."""
    root = _workflow_copy(tmp_path)
    path = root / ".github" / "workflows" / "scorecard.yml"
    text = path.read_text(encoding="utf-8")
    action = next(line for line in text.splitlines() if "ossf/scorecard-action@" in line)
    path.write_text(
        text
        + "\n  again:\n    name: again\n    needs: visibility\n"
        + "    runs-on: ubuntu-latest\n    timeout-minutes: 5\n"
        + "    permissions:\n      contents: read\n    steps:\n"
        + "      - uses: "
        + action.split("uses: ", 1)[1]
        + "\n",
        encoding="utf-8",
    )

    with pytest.raises(CIContractError, match="exactly one job"):
        validate_ci_contract(root)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("  pull_request:\n", "  push:\n    branches: [main]\n  pull_request:\n", "never on push"),
        ("  pull_request:\n", "  merge_group:\n", "never on push"),
        (
            "  pull_request:\n    branches: [main]\n",
            '  pull_request:\n    branches: [main]\n  schedule:\n    - cron: "0 6 * * 1"\n',
            "must not run on a schedule",
        ),
        ("fail-on-severity: moderate", "fail-on-severity: high", "missing required command"),
        ("comment-summary-in-pr: false", "comment-summary-in-pr: true", "missing required command"),
        ("jq -r '.private | tojson'", "jq -r '.private'", "missing required command"),
        ("          persist-credentials: false\n", "", "missing required command"),
        (
            "          comment-summary-in-pr: false\n",
            "          comment-summary-in-pr: false\n        continue-on-error: true\n",
            "forbidden text",
        ),
        (
            "      contents: read\n",
            "      contents: read\n      pull-requests: write\n",
            "unexpected permissions",
        ),
        ("permissions: {}\n", "permissions:\n  contents: read\n", "deny all permissions"),
    ],
    ids=[
        "push",
        "no-pull-request",
        "schedule",
        "severity",
        "comment",
        "string-false-passes",
        "credentials",
        "warn-only",
        "pr-write",
        "workflow-scope",
    ],
)
def test_contract_holds_dependency_review_to_pull_requests_and_a_fail_closed_gate(
    tmp_path: Path, old: str, new: str, message: str
) -> None:
    """Dependency review runs on pull requests only, fails while private and never warns only."""
    root = _workflow_copy(tmp_path)
    _replace(root, "dependency-review.yml", old, new)

    with pytest.raises(CIContractError, match=message):
        validate_ci_contract(root)


def test_the_three_trigger_exemptions_are_disjoint_and_named() -> None:
    assert TOOL.DEFAULT_BRANCH_WORKFLOWS == {"scorecard.yml"}
    assert TOOL.PULL_REQUEST_ONLY_WORKFLOWS == {"dependency-review.yml"}
    assert TOOL.SCHEDULED_WORKFLOWS == {"actions-history-audit.yml", "mutation.yml"}
    classes = (
        TOOL.DEFAULT_BRANCH_WORKFLOWS,
        TOOL.PULL_REQUEST_ONLY_WORKFLOWS,
        TOOL.SCHEDULED_WORKFLOWS,
    )
    assert sum(len(names) for names in classes) == len(frozenset().union(*classes))


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("  workflow_dispatch:\n", "  workflow_dispatch:\n  push:\n", "never run on push"),
        ("  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n", "never run on push"),
        ('  schedule:\n    - cron: "41 4 * * 1"\n', "", "on a schedule and on dispatch"),
        ("  workflow_dispatch:\n", "", "on a schedule and on dispatch"),
        (
            "python -m tools.mutation_gate --config",
            "python -m tools.mutation_gate --cfg",
            "missing",
        ),
        ("--require-hashes -r .github/requirements/requirements-test.txt", "-r x.txt", "missing"),
        ("          if-no-files-found: error\n", "", "missing required command"),
        ("    permissions:\n      contents: read\n", "", "permissions"),
    ],
    ids=["push", "pull-request", "no-schedule", "no-dispatch", "gate", "unhashed", "lost", "perm"],
)
def test_contract_holds_the_mutation_gate_to_its_schedule_and_commands(
    tmp_path: Path, old: str, new: str, message: str
) -> None:
    """The mutation gate runs weekly and on demand from hash-locked tools and keeps its reports."""
    root = _workflow_copy(tmp_path)
    _replace(root, "mutation.yml", old, new)

    with pytest.raises(CIContractError, match=message):
        validate_ci_contract(root)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("sanitizer: address", "sanitizer: undefined", "missing required command"),
        ('FLEET_FUZZ_SCALE: "50"', 'FLEET_FUZZ_SCALE: "1"', "missing required command"),
        ("  pull_request:\n", "", "push and pull_request"),
        ("    permissions:\n      contents: read\n", "", "permissions"),
        ("github.event_name == 'pull_request' && 'code-change'", "true && 'batch'", "missing"),
    ],
    ids=["sanitizer", "scale", "no-pull-request", "permissions", "mode"],
)
def test_contract_holds_the_fuzzers_to_their_modes_and_scale(
    tmp_path: Path, old: str, new: str, message: str
) -> None:
    """ClusterFuzzLite fuzzes changes, pushes and weekly batches; Hypothesis runs at fifty times."""
    root = _workflow_copy(tmp_path)
    path = root / ".github" / "workflows" / "clusterfuzzlite.yml"
    text = path.read_text(encoding="utf-8")
    assert old in text
    # Every occurrence changes: the build and run steps must both lose the setting.
    path.write_text(text.replace(old, new), encoding="utf-8")

    with pytest.raises(CIContractError, match=message):
        validate_ci_contract(root)


def _rewrite(root: Path, name: str, old: str, new: str) -> None:
    path = root / ".clusterfuzzlite" / name
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


@pytest.mark.parametrize(
    ("name", "old", "new", "message"),
    [
        (
            "Dockerfile",
            "base-builder-python@sha256:",
            "base-builder-python:v1#",
            "pinned by digest",
        ),
        ("Dockerfile", "\nCOPY . ", "\nFROM python:3.12\nCOPY . ", "pinned by digest"),
        ("Dockerfile", "\nCOPY . ", "\nRUN pip install atheris\nCOPY . ", "only copy the checkout"),
        ("Dockerfile", "\nCOPY . ", "\nADD https://example.invalid/x /x\nCOPY . ", "only copy"),
        ("build.sh", " --require-hashes", "", "must use --require-hashes"),
    ],
    ids=["tag", "second-image", "run", "add", "unhashed"],
)
def test_contract_holds_the_fuzz_image_to_a_digest_and_the_hash_lock(
    tmp_path: Path, name: str, old: str, new: str, message: str
) -> None:
    root = _workflow_copy(tmp_path)
    _rewrite(root, name, old, new)

    with pytest.raises(CIContractError, match=message):
        validate_ci_contract(root)


@pytest.mark.parametrize("name", ["Dockerfile", "build.sh"])
def test_contract_requires_the_fuzz_build_files(tmp_path: Path, name: str) -> None:
    root = _workflow_copy(tmp_path)
    (root / ".clusterfuzzlite" / name).unlink()

    with pytest.raises(CIContractError, match="Dockerfile and build.sh are required"):
        validate_ci_contract(root)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        (
            "      actions: read  # list main's workflow runs; nothing is written\n",
            "      actions: write\n",
            "must grant actions: read",
        ),
        (
            "      actions: read  # list main's workflow runs; nothing is written\n",
            "",
            "must grant actions: read",
        ),
        ("--exclude-workflow actions-history-audit", "--exclude-workflow ci", "missing"),
        ('  schedule:\n    - cron: "15 6 * * 1"\n', "", "on a schedule and on dispatch"),
    ],
    ids=["actions-write", "no-actions", "excludes-other", "no-schedule"],
)
def test_contract_holds_the_history_audit_to_a_read_only_weekly_run(
    tmp_path: Path, old: str, new: str, message: str
) -> None:
    """The audit reads main's runs, never writes, and leaves out only itself."""
    root = _workflow_copy(tmp_path)
    _replace(root, "actions-history-audit.yml", old, new)

    with pytest.raises(CIContractError, match=message):
        validate_ci_contract(root)


@pytest.mark.parametrize("name", ["extra.yml", "extra.yaml", "notes.md"])
def test_contract_refuses_a_workflow_it_does_not_register(tmp_path: Path, name: str) -> None:
    """A workflow file outside the registry would run without any of these checks."""
    root = _workflow_copy(tmp_path)
    shutil.copy(
        root / ".github" / "workflows" / "licence.yml", root / ".github" / "workflows" / name
    )

    with pytest.raises(
        CIContractError, match=f"unregistered workflow escapes the contract: .*{name}"
    ):
        validate_ci_contract(root)


SIGNING_OIDC = (
    "      id-token: write  # sign the SLSA provenance with this workflow's OIDC identity\n"
)
RELEASE_WRITE = "      contents: write  # create the GitHub release and upload its files\n"
TAG_GATE = "    if: startsWith(github.ref, 'refs/tags/v')\n"


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ('    tags: ["v*"]\n', "", "missing required command"),
        (
            "    needs: [artifacts, reproduce, compare]\n" + TAG_GATE,
            "    needs: [artifacts, reproduce, compare]\n",
            "attest must run only for a version tag",
        ),
        (
            "    needs: [attest]\n" + TAG_GATE,
            "    needs: [attest]\n",
            "release must run only for a version tag",
        ),
        (
            "  cancel-in-progress: ${{ !startsWith(github.ref, 'refs/tags/v') }}\n",
            "  cancel-in-progress: true\n",
            "never cancel a run that publishes",
        ),
        (SIGNING_OIDC, "", "exactly the signing permissions"),
        (SIGNING_OIDC, SIGNING_OIDC + "      packages: write\n", "packages"),
        (RELEASE_WRITE, RELEASE_WRITE + "      packages: write\n", "packages"),
        (RELEASE_WRITE, "      contents: read\n", "only contents: write"),
        (
            "          sha256sum --check --strict release-checksums.txt\n",
            "",
            "missing required command",
        ),
        ("does not name the packaged version", "is another version", "missing required command"),
        ("              --deny-self-hosted-runners\n", "", "missing required command"),
        ("            --verify-tag \\\n", "", "missing required command"),
        ("git show origin/main:", "git show HEAD:", "missing required command"),
        ('          test "$signed_name" = "$RELEASE_TAG"\n', "", "missing required command"),
    ],
    ids=[
        "no-tag-trigger",
        "untagged-attest",
        "untagged-release",
        "cancellable",
        "no-id-token",
        "packages-in-attest",
        "packages-in-release",
        "read-only-release",
        "unchecked-payload",
        "broken-version-check",
        "self-hosted-provenance",
        "unverified-tag",
        "signers-from-the-tag",
        "renamed-tag",
    ],
)
def test_contract_holds_the_release_to_a_verified_signed_tag(
    tmp_path: Path, old: str, new: str, message: str
) -> None:
    """Only a tag signs and releases, never cancelled, and only after every check."""
    root = _workflow_copy(tmp_path)
    _replace(root, "sbom.yml", old, new)

    with pytest.raises(CIContractError, match=message):
        validate_ci_contract(root)


def test_no_job_may_call_another_workflow(tmp_path: Path) -> None:
    root = _workflow_copy(tmp_path)
    _replace(
        root,
        "licence.yml",
        "jobs:\n",
        "jobs:\n  extra:\n    permissions:\n      contents: read\n"
        "    uses: ./.github/workflows/sbom.yml\n",
    )

    with pytest.raises(CIContractError, match="must not call another workflow"):
        validate_ci_contract(root)


def test_a_step_may_name_self_hosted_runners_but_a_job_may_not_use_one(tmp_path: Path) -> None:
    """The release refuses provenance built on a self-hosted runner without being one."""
    validate_ci_contract(ROOT)
    root = _workflow_copy(tmp_path)
    _replace(
        root,
        "sbom.yml",
        "    needs: [attest]\n" + TAG_GATE + "    runs-on: ubuntu-latest\n",
        "    needs: [attest]\n" + TAG_GATE + "    runs-on: [self-hosted]\n",
    )

    with pytest.raises(CIContractError, match="self-hosted"):
        validate_ci_contract(root)


@pytest.mark.parametrize(
    "filename",
    sorted(
        set(TOOL.REQUIRED_WORKFLOWS)
        - TOOL.DEFAULT_BRANCH_WORKFLOWS
        - TOOL.PULL_REQUEST_ONLY_WORKFLOWS
        - TOOL.SCHEDULED_WORKFLOWS
    ),
)
def test_every_other_workflow_still_needs_pull_request(tmp_path: Path, filename: str) -> None:
    """Only Scorecard is push-only, dependency review pull-request-only, mutation scheduled."""
    root = _workflow_copy(tmp_path)
    _replace(root, filename, "\n  pull_request:", "\n  merge_group:")

    with pytest.raises(CIContractError, match="push and pull_request"):
        validate_ci_contract(root)


@pytest.mark.parametrize(
    "action",
    [
        "actions/deploy-pages@" + "0" * 40,
        "actions/upload-pages-artifact@" + "0" * 40,
    ],
    ids=["deploy-pages", "upload-pages-artifact"],
)
def test_contract_refuses_a_pages_deployment_outside_the_docs_workflow(
    tmp_path: Path, action: str
) -> None:
    """Only docs.yml publishes the documentation site; any other workflow is refused."""
    root = _workflow_copy(tmp_path)
    _replace(root, "ci.yml", "\njobs:\n", f"\n# uses: {action}\njobs:\n")

    with pytest.raises(CIContractError, match="forbidden text"):
        validate_ci_contract(root)


_PAGES_JOB = (
    "    needs: site\n"
    "    if: ${{ !cancelled() && needs.site.result == 'success' && "
    "github.event_name != 'pull_request' && github.ref == 'refs/heads/main' }}\n"
)
_AXE_DIGEST = '          echo "${AXE_TARBALL_SHA256}  axe-core.tgz" | sha256sum --check --strict\n'


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        (
            "      id-token: write  # the OIDC token the Pages deployment is authorised with\n",
            "      id-token: write  # the OIDC token the Pages deployment is authorised with\n"
            "      actions: read\n",
            "exactly the Pages permissions",
        ),
        (
            _PAGES_JOB,
            "    needs: site\n    if: ${{ github.event_name != 'pull_request' }}\n",
            "only main's audited site",
        ),
        (
            _PAGES_JOB,
            # GitHub skips this job when the archive jobs were skipped, as on every push.
            "    needs: site\n"
            "    if: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}\n",
            "only main's audited site",
        ),
        (_PAGES_JOB, _PAGES_JOB.replace("    needs: site\n", ""), "only main's audited site"),
        ("      name: github-pages\n", "      name: pages\n", "missing required command"),
    ],
    ids=[
        "extra-permission",
        "pull-request-deploy",
        "skipped-with-the-archive",
        "unaudited-deploy",
        "no-environment",
    ],
)
def test_contract_publishes_only_the_audited_site_of_main(
    tmp_path: Path, old: str, new: str, message: str
) -> None:
    """The deploy job holds only the Pages permissions and publishes main's audited site."""
    root = _workflow_copy(tmp_path)
    _replace(root, "docs.yml", old, new)

    with pytest.raises(CIContractError, match=message):
        validate_ci_contract(root)


def test_contract_requires_the_documentation_lock_audit(tmp_path: Path) -> None:
    """Every hash-locked profile, the documentation one included, is audited."""
    root = _workflow_copy(tmp_path)
    _replace(
        root,
        "security-audit.yml",
        "          -r .github/requirements/requirements-docs.txt\n",
        "          -r .github/requirements/requirements-tools.txt\n",
    )

    with pytest.raises(CIContractError, match="missing required command"):
        validate_ci_contract(root)


@pytest.mark.parametrize("filename", ["ci.yml", "clusterfuzzlite.yml"])
def test_contract_refuses_a_workflow_that_rewrites_snapshots(tmp_path: Path, filename: str) -> None:
    """Report snapshots change only in a reviewed commit, never by being rewritten in CI."""
    root = _workflow_copy(tmp_path)
    _replace(root, filename, "\njobs:\n", "\nenv:\n  FLEET_UPDATE_SNAPSHOTS: '1'\n\njobs:\n")

    with pytest.raises(CIContractError, match="forbidden text 'FLEET_UPDATE_SNAPSHOTS'"):
        validate_ci_contract(root)


def test_contract_refuses_a_browser_download(tmp_path: Path) -> None:
    """The audit uses the runner's Chrome; a Playwright browser download is refused."""
    root = _workflow_copy(tmp_path)
    _replace(
        root,
        "docs.yml",
        "      - name: Audit every page for WCAG 2.2 AA\n",
        "      - run: python -m playwright install chromium\n"
        "      - name: Audit every page for WCAG 2.2 AA\n",
    )

    with pytest.raises(CIContractError, match="forbidden text"):
        validate_ci_contract(root)


@pytest.mark.parametrize("job", ["site", "archive"])
@pytest.mark.parametrize(
    "removed",
    [_AXE_DIGEST, "python tools/check_docs_accessibility.py audit"],
    ids=["no-digest", "no-audit"],
)
def test_contract_requires_the_digest_checked_accessibility_audit(
    tmp_path: Path, removed: str, job: str
) -> None:
    """Both jobs that build pages check axe-core's digest and audit what they built."""
    root = _workflow_copy(tmp_path)
    path = root / ".github" / "workflows" / "docs.yml"
    before, name, after = path.read_text(encoding="utf-8").partition(f"\n  {job}:\n")
    assert removed in after
    replacement = "" if removed == _AXE_DIGEST else "true"
    path.write_text(before + name + after.replace(removed, replacement, 1), encoding="utf-8")

    with pytest.raises(CIContractError, match=f"docs.yml {job} job is missing"):
        validate_ci_contract(root)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("github.event_name == 'workflow_dispatch' && ", "", "only on request, from main"),
        (
            "      contents: write  #",
            "      actions: read\n      contents: write  #",
            "only contents",
        ),
        ("    needs: archive\n", "", "only contents: write"),
        (
            "    if: ${{ needs.archive.outputs.new == 'true' }}\n",
            "    if: ${{ always() }}\n",
            "only an audited new release",
        ),
        (
            "          push origin HEAD:refs/heads/gh-pages\n",
            "          push --force origin HEAD:refs/heads/main\n",
            "only check the bundle and push gh-pages",
        ),
        (
            "      - name: Push the archive\n",
            "      - run: python -m pip --version\n      - name: Push the archive\n",
            "only check the bundle and push gh-pages",
        ),
        (
            "cancel-in-progress: ${{ github.event_name == 'pull_request' }}",
            "cancel-in-progress: true",
            "never cancel a run that publishes",
        ),
    ],
    ids=[
        "archive-on-push",
        "store-permission",
        "store-without-archive",
        "store-always",
        "store-pushes-main",
        "store-runs-more",
        "cancelled-half-way",
    ],
)
def test_contract_holds_the_job_that_writes_gh_pages(
    tmp_path: Path, old: str, new: str, message: str
) -> None:
    """Write access sits in one job, which only checks a bundle and moves gh-pages forward."""
    root = _workflow_copy(tmp_path)
    _replace(root, "docs.yml", old, new)

    with pytest.raises(CIContractError, match=message):
        validate_ci_contract(root)


def test_contract_lets_the_release_start_only_the_documentation(tmp_path: Path) -> None:
    """The job that asks for the archive may start a workflow and do nothing else."""
    root = _workflow_copy(tmp_path)
    grant = "      actions: write  # start docs.yml\n"
    _replace(root, "sbom.yml", grant, grant + "      contents: read\n")

    with pytest.raises(CIContractError, match="only actions: write"):
        validate_ci_contract(root)


_CHECKOUT = "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (_CHECKOUT + "        with:\n          persist-credentials: false\n", _CHECKOUT),
        (
            _CHECKOUT + "        with:\n          persist-credentials: false\n",
            _CHECKOUT + "        with:\n          persist-credentials: true\n",
        ),
        (
            _CHECKOUT + "        with:\n          persist-credentials: false\n",
            _CHECKOUT + "        with:\n          persist-credentials: 'false'\n",
        ),
        (
            _CHECKOUT + "        with:\n          persist-credentials: false\n",
            _CHECKOUT + "        with: plain\n",
        ),
    ],
    ids=["no-options", "kept", "text-false", "options-not-a-mapping"],
)
def test_contract_refuses_a_checkout_that_keeps_the_token(
    tmp_path: Path, old: str, new: str
) -> None:
    """Every checkout drops the job token from .git/config; only a boolean false will do."""
    root = _workflow_copy(tmp_path)
    _replace(root, "ci.yml", old, new)

    with pytest.raises(CIContractError, match="persist-credentials: false"):
        validate_ci_contract(root)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (
            f'        run: bash tools/install_workflow_scanners.sh {SCANNERS}"\n',
            "        run: true\n",
        ),
        (
            f"          {SCANNERS}/actionlint\" -format '{{{{json .}}}}' .github/workflows/*.yml\n",
            f'          {SCANNERS}/actionlint" .github/workflows/*.yml\n',
        ),
        (
            f'          {SCANNERS}/zizmor" --persona pedantic --strict-collection\n',
            f'          {SCANNERS}/zizmor" --persona regular\n',
        ),
        ("          scandir: ./tools\n", "          scandir: ./demos\n"),
        (
            f'          tools/run_hadolint.sh {SCANNERS}/hadolint"\n',
            "          tools/run_hadolint.sh\n",
        ),
    ],
    ids=["no-install", "no-actionlint", "zizmor-regular", "no-tools-shellcheck", "no-hadolint"],
)
def test_contract_requires_the_workflow_and_shell_scanners(
    tmp_path: Path, old: str, new: str
) -> None:
    """Actionlint, pedantic Zizmor, ShellCheck over tools and Hadolint run in security-audit.yml."""
    root = _workflow_copy(tmp_path)
    _replace(root, "security-audit.yml", old, new)

    with pytest.raises(CIContractError, match="missing required command"):
        validate_ci_contract(root)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        (
            "      - name: Locked test dependency audit\n        if: ${{ !cancelled() }}\n",
            "      - name: Locked test dependency audit\n",
            "run after an earlier failure",
        ),
        (
            "      - name: Workflow security\n        if: ${{ !cancelled() }}\n",
            "      - name: Workflow security\n        if: success()\n",
            "run after an earlier failure",
        ),
        (
            "      - name: Keep the scan evidence\n        if: ${{ always() }}\n",
            "      - name: Keep the scan evidence\n        if: ${{ !cancelled() }}\n",
            "evidence always",
        ),
        (
            "          -r .github/requirements/requirements-test.txt\n",
            "          -r .github/requirements/requirements-docs.txt\n",
            "missing required command",
        ),
        (
            "        run: python tools/check_scan_evidence.py --directory scan-evidence\n",
            "        run: true\n",
            "missing required command",
        ),
    ],
    ids=["unconditional", "success-only", "upload-late", "test-lock-unaudited", "no-classifier"],
)
def test_contract_keeps_every_scanner_running_and_classified(
    tmp_path: Path, old: str, new: str, message: str
) -> None:
    """One failed scanner never hides the later ones, and every scan is classified."""
    root = _workflow_copy(tmp_path)
    _replace(root, "security-audit.yml", old, new)

    with pytest.raises(CIContractError, match=message):
        validate_ci_contract(root)


def test_contract_refuses_a_security_job_without_its_scanner_steps(tmp_path: Path) -> None:
    """A scans job cut down to its setup cannot pass as every scanner running."""
    root = _workflow_copy(tmp_path)
    path = root / ".github" / "workflows" / "security-audit.yml"
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    workflow["jobs"]["scans"]["steps"] = workflow["jobs"]["scans"]["steps"][:5]
    text = path.read_text(encoding="utf-8")
    markers = "\n".join(f"# {marker}" for marker in TOOL.REQUIRED_WORKFLOWS["security-audit.yml"])
    path.write_text(yaml.safe_dump(workflow, sort_keys=False) + markers + "\n", encoding="utf-8")
    assert text != path.read_text(encoding="utf-8")

    with pytest.raises(CIContractError, match="keep its scanner steps"):
        validate_ci_contract(root)


def test_contract_keeps_codeql_to_paths_outside_the_semgrep_cases(tmp_path: Path) -> None:
    """CodeQL leaves out only the deliberately unsafe Semgrep cases, and the exclusion is pinned."""
    root = _workflow_copy(tmp_path)
    _replace(root, "codeql.yml", "              - tests/semgrep\n", "              - tests\n")

    with pytest.raises(CIContractError, match="missing required command"):
        validate_ci_contract(root)


def test_ci_installs_one_offline_wheel_per_job() -> None:
    """The planner and all four consumers must share the same locked build."""
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    commands = {
        name: [step.get("run", "") for step in job["steps"]]
        for name, job in workflow["jobs"].items()
    }
    assert (
        sum(
            line.strip() == 'bash tools/install_ci_wheel.sh "$planner"'
            for command in commands["timings"]
            for line in command.splitlines()
        )
        == 1
    )
    for job in ("tests", "checks", "quality", "native-windows-custody"):
        assert commands[job].count("bash tools/install_ci_wheel.sh python") == 1
    assert all("--no-deps ." not in run for steps in commands.values() for run in steps)


@pytest.mark.parametrize("distribution", ["synapse-channel-fleet", "unexpected-project"])
def test_ci_installs_only_the_local_fleet_wheel(tmp_path: Path, distribution: str) -> None:
    """Build without an index and inspect the actual installed package and its data."""
    project = tmp_path / "project with spaces"
    target = tmp_path / "installed"
    scratch = tmp_path / "build scratch"
    scratch.mkdir()
    project.mkdir()
    for folder in ("src", "deploy", "demos", "LICENSES"):
        shutil.copytree(ROOT / folder, project / folder)
    for name in ("README.md", "LICENSE"):
        shutil.copyfile(ROOT / name, project / name)
    metadata = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    (project / "pyproject.toml").write_text(
        metadata.replace('name = "synapse-channel-fleet"', f'name = "{distribution}"'),
        encoding="utf-8",
    )
    result = subprocess.run(
        ["bash", str(ROOT / "tools/install_ci_wheel.sh"), sys.executable],
        cwd=project,
        env={
            **os.environ,
            "PIP_NO_INDEX": "1",
            "PIP_TARGET": str(target),
            "TMPDIR": str(scratch),
        },
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert not list(scratch.iterdir())
    if distribution == "unexpected-project":
        assert result.returncode != 0
        assert "expected one Fleet wheel" in result.stderr
        assert not target.exists()
        return
    assert result.returncode == 0, result.stdout + result.stderr
    assert len(list(target.glob("*.dist-info"))) == 1
    for item in ("__init__.py", "py.typed", "core_compatibility.json"):
        assert (target / "synapse_fleet" / item).read_bytes() == (
            project / "src/synapse_fleet" / item
        ).read_bytes()
