# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — responsibility-split workflow contract validator
"""Validate Fleet CI structure, immutable actions, and fail-closed commands."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final, cast

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.ci_shard_workflow import validate_shard_workflow

ACTION_PATTERN: Final = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$"
)
REQUIRED_WORKFLOWS: Final[dict[str, tuple[str, ...]]] = {
    "ci.yml": (
        "ruff check src tests tools",
        "npm ci --ignore-scripts --no-audit --no-fund --prefix .github/pyright",
        '.github/pyright/node_modules/.bin/pyright --pythonpath "$(command -v python)"',
        "ruff format --check src tests tools",
        "-r .github/requirements/requirements-import-linter.txt",
        "-r .github/requirements/requirements-deptry.txt",
        "PYTHONPATH=src lint-imports --no-cache --no-logo .importlinter",
        "deptry src",
        'python -m tools.check_complexity_budget --walk-from "$PUSH_BEFORE" --to "$PUSH_TIP"',
        "python -m tools.check_complexity_budget --baseline HEAD^",
        "python -m tools.check_docstring_budget",
        "python -m tools.check_test_time_limits",
        "python -m tools.check_number_reads",
        "python -m tools.check_changelog_fragments",
        "-r .github/requirements/requirements-vulture.txt",
        'bash tools/run_vulture_report.sh "$RUNNER_TEMP/vulture-report"',
        "path: ${{ runner.temp }}/vulture-report",
        "tests/test_complexity_budget.py",
        "mypy",
        "mypy --strict tests/test_journal_lock.py tests/test_journal_retention.py",
        "mypy --strict tests/test_journal_retention_plan_platforms.py",
        "mypy --strict tests/test_journal_checkpoint_platforms.py "
        "tests/checkpoint_permission_support.py",
        "mypy --strict tests/test_safe_input_name_platforms.py",
        'export COVERAGE_FILE="${RUNNER_TEMP}/fleet-ci-tools.coverage"',
        "mypy --strict tests/test_proxy_deployment.py",
        "mypy --strict tests/test_licence_portable_inputs.py",
        "mypy --strict tests/test_cli_without_posix_locks.py",
        "tests/receipt_sharing_support.py",
        "tests/lock_lifecycle_support.py",
        "tests/maintenance_live_support.py",
        (
            "mypy --strict tests/spend_owner_support.py tests/test_spend_client.py "
            "tests/test_spend_cli.py tests/test_spend_two_hub_evidence.py"
        ),
        (
            "mypy --strict --explicit-package-bases tools/*.py "
            "tests/test_{build_provenance_input,check_action_pins,"
            "check_ci_contract,complexity_budget,check_commit_trailers,check_licence_boundary,check_private_access,hook_python,repack_sdist,ci_shard_schedule,ci_shard_plan,ci_shard_native,pytest_shard,ci_shard_artifacts,ci_shard_workflow,ci_timing_snapshot,link_check_workflow,workflow_runner_hardening,devcontainer,docs_site,check_docs_accessibility,install_osv_scanner,check_api_breaks,generate_llms_txt,dependency_review_workflow,semgrep_policy,check_scan_evidence,preflight,mutation_gate,fuzz_fleet_inputs,github_actions_history_audit,ci_coverage_ledger,check_docstring_budget,check_test_time_limits,check_number_reads,check_changelog_fragments,check_lean_axioms,finish_release_sbom,build_release_vex,build_release_cle,build_release_csaf,docs_release_archive}.py"
        ),
        "sudo apt-get install --no-install-recommends --yes strace libseccomp2",
        (
            "docker pull python@sha256:"
            "df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"
        ),
        "--output ci-complete --fail-under 95.71",
        "-W error::ResourceWarning",
        "-W error::pytest.PytestUnraisableExceptionWarning",
        "--cov=tools --cov-branch --cov-fail-under=100",
        "tools/check_ci_contract.py",
        "python tools/check_private_access.py --check",
        'python tools/check_api_breaks.py --base "$base" --default-branch origin/main',
        'python -m pytest --doctest-modules -p no:cacheprovider -o addopts= "${modules[@]}"',
        "python tools/generate_llms_txt.py --check",
        'tools/run_semgrep.sh "$RUNNER_TEMP/semgrep/bin/semgrep"',
        "--no-deps --require-hashes -r .github/requirements/requirements-semgrep.txt",
        "tests/test_check_private_access.py",
    ),
    "compatibility.yml": (
        "requirements-test.txt",
        "requirements-core-nminus1.txt",
        "python -m build --wheel --no-isolation",
        "validate_installed_core_compatibility",
        "validate_diagnostic_core_compatibility",
    ),
    "dependency-compatibility.yml": (
        "workflow_dispatch:",
        "schedule:",
        "vars.FLEET_SCHEDULED_DEPENDENCY_CANARY == 'true'",
        """(github.event_name == 'schedule' || inputs.preview_next_python) && '["highest"]'""",
        """inputs.preview_next_python && '["3.16-dev"]'""",
        """'["3.11","3.12","3.13","3.14","3.15"]'""",
        """'["lowest-direct"]'""",
        "allow-prereleases: ${{ inputs.preview_next_python == true }}",
        "-r .github/requirements/requirements-dependency-compatibility.txt",
        'python" -m build --wheel --no-isolation',
        "tools/run_dependency_compatibility.sh",
        "/dependency-compatibility/*/runtime-tests.xml",
    ),
    "pre-commit.yml": (
        "-r .github/requirements/requirements-config-lint.txt",
        "npm ci --prefix .github/markdownlint --ignore-scripts",
        "for hook in yamllint markdownlint taplo vale; do",
        'python -m pre_commit run "$hook" --all-files --show-diff-on-failure',
    ),
    "security-audit.yml": (
        "bandit -q -r src tools -f json -o scan-evidence/bandit.json",
        "pip-audit --require-hashes --disable-pip --no-deps",
        "-r .github/requirements/requirements-tools.txt",
        "-r .github/requirements/requirements-docs.txt",
        "-r .github/requirements/requirements-test.txt",
        "-r .github/requirements/requirements-core-nminus1.txt",
        "tools/record_scan.sh pip-audit-requirements-config-lint",
        "tools/record_scan.sh pip-audit-requirements-random-order",
        "tools/record_scan.sh pip-audit-requirements-runtime",
        "-r .github/requirements/requirements-random-order.txt",
        "tools/record_scan.sh pip-audit-requirements-import-linter",
        "tools/record_scan.sh pip-audit-requirements-deptry",
        "tools/record_scan.sh pip-audit-requirements-vulture",
        "tools/record_scan.sh pip-audit-requirements-dependency-compatibility",
        "tools/record_scan.sh pip-audit-requirements-release-validation",
        "tools/record_scan.sh pip-audit-requirements-diffoscope",
        "tools/record_scan.sh pip-audit-requirements-semgrep",
        "-r .github/requirements/requirements-semgrep.txt",
        "--format json --output-file scan-evidence/osv-scanner.json",
        "--report-format json --report-path scan-evidence/gitleaks.json",
        "python tools/check_scan_evidence.py --directory scan-evidence",
        "if-no-files-found: error",
        'python tools/install_osv_scanner.py --destination "$RUNNER_TEMP/osv/osv-scanner"',
        'tools/run_osv_scanner.sh "$RUNNER_TEMP/osv/osv-scanner"',
        "tools/check_action_pins.py",
        "GITLEAKS_CHECKSUMS_SHA256: "
        "061476c21adaf5441516f96f185c1a4706a83cd6329b9b38762271b3d4a52fae",
        "GITLEAKS_ARCHIVE_SHA256: 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
        "sha256sum --check --strict",
        "gitleaks git --config=.gitleaks.toml --redact --no-banner",
        "crate-ci/typos@",
        "ludeeus/action-shellcheck@",
        "scandir: ./tools",
        'bash tools/install_workflow_scanners.sh "$RUNNER_TEMP/workflow-scanners"',
        "\"$RUNNER_TEMP/workflow-scanners/actionlint\" -format '{{json .}}' "
        ".github/workflows/*.yml",
        '"$RUNNER_TEMP/workflow-scanners/zizmor" --persona pedantic --strict-collection',
        'tools/run_hadolint.sh "$RUNNER_TEMP/workflow-scanners/hadolint"',
    ),
    "licence.yml": (
        "reuse lint",
        "tools/check_licence_boundary.py",
        "mypy --strict tests/test_owner_mark_licences.py",
        "python -m pytest -p no:cacheprovider tests/test_owner_mark_licences.py",
    ),
    "sbom.yml": (
        "python -m venv build/release",
        "tools/build_release_packages.sh dist",
        "-r .github/requirements/requirements-release-validation.txt",
        "build/release/bin/validate-pyproject pyproject.toml",
        "build/release/bin/python -m twine check --strict dist/*.whl dist/*.tar.gz",
        'build/release/bin/python -m wheel unpack --dest "$unpacked" dist/*.whl',
        "build/release/bin/check-wheel-contents dist/*.whl",
        "tools/build_release_packages.sh reproduced",
        "needs: [artifacts, reproduce]",
        "tools/compare_release_payloads.sh release-artifact reproduced-dist",
        "-r .github/requirements/requirements-diffoscope.txt",
        "/reproducibility/diffoscope.txt",
        "build/release/bin/cyclonedx-py environment build/artifact-smoke/bin/python",
        "-r .github/requirements/requirements-runtime.txt",
        "build/release/bin/python tools/finish_release_sbom.py dist/sbom.cdx.json",
        "build/release/bin/python tools/build_release_vex.py",
        "--analyses security/vex-analyses.json",
        "--artifact dist/vex.cdx.json",
        "build/release/bin/python tools/build_release_cle.py",
        "CLE_SCHEMA_SHA256: 7023b8991005a2af6a4cc8b5eedae63d9c7646fca9dd2e225142a9e5fd6624f9",
        "--artifact dist/cle.json",
        "tools/fetch_csaf_schemas.sh build/csaf-schemas",
        "build/release/bin/python tools/build_release_csaf.py",
        "--register security/advisories.json",
        'advisories+=(--artifact "$document")',
        'dist/sbom.cdx.json dist/vex.cdx.json dist/cle.json "${advisories[@]}"',
        "validator = JsonStrictValidator(SchemaVersion.V1_6)",
        "sha256sum",
        "build/release/bin/python tools/build_provenance_input.py",
        "actions/upload-artifact@",
        '    tags: ["v*"]\n',
        "if: startsWith(github.ref, 'refs/tags/v')",
        "sha256sum --check --strict release-checksums.txt",
        "actions/attest@",
        "subject-checksums: release-artifact/release-checksums.txt",
        "does not name the packaged version",
        "gh attestation verify",
        '--signer-workflow "${GITHUB_REPOSITORY}/.github/workflows/sbom.yml"',
        "--deny-self-hosted-runners",
        "sha256sum --check --strict SHA256SUMS",
        "gh release create",
        "--verify-tag",
        "git show origin/main:.github/allowed_signers",
        "verify-tag --format='%(tag)' \"$RELEASE_TAG\"",
        'test "$signed_name" = "$RELEASE_TAG"',
    ),
    "codeql.yml": (
        "github/codeql-action/init@",
        "            paths-ignore:\n",
        "              - tests/semgrep\n",
        "github/codeql-action/analyze@",
        "upload: ${{ steps.visibility.outputs.private == 'false' && 'always' || 'never' }}",
        "upload-database: ${{ steps.visibility.outputs.private == 'false' }}",
        "\"${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}\" | jq -r '.private'",
        "if: ${{ steps.visibility.outputs.private != 'false' }}",
        "jq -s '[.[].runs[].results[]?] | length'",
        'test "${findings}" -eq 0',
    ),
    "link-check.yml": (
        "lycheeverse/lychee-action@",
        "'./**/*.md'",
        "--max-retries 5",
        "fail: true",
        "failIfEmpty: true",
    ),
    "docs.yml": (
        "--require-hashes -r .github/requirements/requirements-docs.txt",
        'mkdocs build --strict --site-dir "${RUNNER_TEMP}/pages/synapse-channel-fleet"',
        'bash tools/archive_release_docs.sh "$RELEASE_TAG" "${RUNNER_TEMP}/archive"',
        "python tools/docs_release_archive.py export-overlay",
        "actions/upload-pages-artifact@",
        "actions/deploy-pages@",
        "name: github-pages",
    ),
    "scorecard.yml": (
        "ossf/scorecard-action@",
        "publish_results: true",
        "\"${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}\" | jq -r '.private'",
        "::error::Scorecard runs only while the repository is public (no GitHub Advanced Security)",
        "if: ${{ needs.visibility.outputs.private == 'false' }}",
        "fail_on_publish_error: true",
        "if-no-files-found: error",
    ),
    "clusterfuzzlite.yml": (
        "google/clusterfuzzlite/actions/build_fuzzers@",
        "google/clusterfuzzlite/actions/run_fuzzers@",
        "sanitizer: address",
        "mode: ${{ github.event_name == 'pull_request' && 'code-change' || 'batch' }}",
        "--require-hashes -r .github/requirements/requirements-test.txt",
        'FLEET_FUZZ_SCALE: "50"',
        "python -m pytest -q tests/fuzz",
    ),
    "commit-trailers.yml": (
        "fetch-depth: 0",
        "github.event_name == 'push' && github.sha || github.ref",
        'git rev-list --reverse "$RANGE"',
        'git show "$commit:tools/check_commit_trailers.py" > "$RUNNER_TEMP/gate.py"',
        'python "$RUNNER_TEMP/gate.py" "$RUNNER_TEMP/message"',
        'range="$BASELINE..HEAD"',
    ),
    "actions-history-audit.yml": (
        "--branch main",
        "--limit 500",
        "--json databaseId,conclusion,status,workflowName,workflowDatabaseId,"
        "headSha,headBranch,createdAt,event,displayTitle",
        "python tools/audit_github_actions_history.py",
        "--exclude-workflow actions-history-audit",
        "if-no-files-found: error",
    ),
    "platforms.yml": (
        "ubuntu-24.04-arm",
        'python: "3.14t"',
        "export PYTHON_GIL=0",
        (
            "docker pull python@sha256:"
            "df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"
        ),
        "import sys, synapse_fleet, synapse_channel, cryptography, websockets;",
        "assert not sys._is_gil_enabled()",
        "--require-hashes -r .github/requirements/requirements-test.txt",
        "bash tools/install_ci_wheel.sh python",
        "-W error::ResourceWarning -W error::pytest.PytestUnraisableExceptionWarning",
    ),
    "formal.yml": (
        "leanprover/lean-action@",
        'build-args: "--wfail"',
        'leanchecker-args: "FleetFormal"',
        'python3 ../../tools/check_lean_axioms.py --report "${RUNNER_TEMP}/axioms.txt" --root .',
        'diff -u conformance.json "${RUNNER_TEMP}/conformance.json"',
    ),
    "mutation.yml": (
        "--require-hashes -r .github/requirements/requirements-test.txt",
        "bash tools/install_ci_wheel.sh python",
        "python -m tools.mutation_gate --config tools/mutation_targets.toml",
        "if-no-files-found: error",
    ),
    "dependency-review.yml": (
        "actions/dependency-review-action@",
        "fail-on-severity: moderate",
        "comment-summary-in-pr: false",
        '"${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}" | jq -r \'.private | tojson\')"',
        "this check fails rather than pass unreviewed",
        "persist-credentials: false",
    ),
}
DEFAULT_BRANCH_WORKFLOWS: Final = frozenset({"scorecard.yml"})
"""Workflows that run on push, and may run on a schedule, but never on pull_request.

Scorecard rates the default branch; a pull request has no score of its own.
"""
TAG_GATED_JOBS: Final = {
    ("sbom.yml", "attest"): "startsWith(github.ref, 'refs/tags/v')",
    ("sbom.yml", "release"): "startsWith(github.ref, 'refs/tags/v')",
    ("sbom.yml", "documentation"): "startsWith(github.ref, 'refs/tags/v')",
}
"""The jobs that sign, publish and document a release, limited to a version tag."""
CONCURRENCY: Final = {
    "sbom.yml": "${{ !startsWith(github.ref, 'refs/tags/v') }}",
    "docs.yml": "${{ github.event_name == 'pull_request' }}",
}
"""The runs that a newer run may cancel, where that is not every run.

A release run, and a run that writes gh-pages or publishes the site, never stops half way.
"""
SCHEDULED_WORKFLOWS: Final = frozenset({"actions-history-audit.yml", "mutation.yml"})
"""Workflows that run on a schedule and on manual dispatch, never on push or pull_request.

The mutation gate runs the target's tests once per mutant, which takes minutes;
it measures the kill rate weekly and on demand instead of on every change. The
history audit reads the runs of main weekly.
"""
PULL_REQUEST_ONLY_WORKFLOWS: Final = frozenset({"dependency-review.yml"})
"""Workflows that run on pull_request but never on push or a schedule.

Dependency review compares a pull request's base and head, so it has nothing to
review on a push. It can run only while the repository is public, and fails
while it is private rather than pass unreviewed. Every other workflow runs on
both push and pull_request.
"""
FORBIDDEN_TEXT: Final = (
    "pull_request_target",
    "continue-on-error:",
    "pypa/gh-action-pypi-publish",
    "twine upload",
    "id-token: write",
    "packages: write",
    "contents: write",
    "gitleaks/gitleaks-action@",
    # Only docs.yml publishes, and only the audited site of main to GitHub Pages.
    "actions/deploy-pages@",
    "actions/upload-pages-artifact@",
    # The accessibility audit drives the runner's own Chrome; no browser is downloaded.
    "playwright install",
    # Snapshots change only in a reviewed commit, never by rewriting them in CI.
    "FLEET_UPDATE_SNAPSHOTS",
)
FORBIDDEN_TEXT_EXCEPTIONS: Final[dict[str, frozenset[str]]] = {
    "ci.yml": frozenset({"id-token: write"}),
    "scorecard.yml": frozenset({"id-token: write"}),
    "sbom.yml": frozenset({"id-token: write", "contents: write"}),
    "docs.yml": frozenset(
        {
            "id-token: write",
            "contents: write",
            "actions/deploy-pages@",
            "actions/upload-pages-artifact@",
        }
    ),
}
"""Forbidden text four workflows need: the coverage figure that Codecov shows, the
published score, the signed GitHub release, and the documentation site published to
GitHub Pages with the archived releases of the gh-pages branch.

The licence boundary check holds the same four workflows to the same capabilities.
"""
PAGES_PERMISSIONS: Final = {"pages": "write", "id-token": "write"}
"""The only permissions of the job that publishes the documentation site."""
PAGES_CONDITION: Final = (
    "${{ !cancelled() && needs.site.result == 'success' && github.event_name != 'pull_request' "
    "&& github.ref == 'refs/heads/main' }}"
)
"""The documentation site is published from main, after its audit, and never for a pull request.

The status function matters: without one GitHub skips the job whenever the archive jobs
before the audit are skipped, which is the case on every push.
"""
ARCHIVE_CONDITION: Final = (
    "${{ github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' "
    "&& inputs.release_tag != '' }}"
)
"""The documentation of a release is archived only on request, with the tools of main."""
AUDITED_PAGES: Final = {
    "site": "${RUNNER_TEMP}/pages",
    "archive": "${RUNNER_TEMP}/archive/pages",
}
"""The jobs of docs.yml that build pages, and the folder whose every page they audit."""
AXE_BY_DIGEST: Final = (
    'echo "${AXE_TARBALL_SHA256}  axe-core.tgz" | sha256sum --check --strict',
    '--tarball axe-core.tgz --output axe.min.js --sha256 "${AXE_SCRIPT_SHA256}"',
)
"""axe-core is used only after the digests of its tarball and of its script hold."""
SIGNING_PERMISSIONS: Final = {
    "actions": "read",
    "artifact-metadata": "write",
    "attestations": "write",
    "contents": "read",
    "id-token": "write",
}
"""The exact grant of the job that signs release provenance."""


class CIContractError(ValueError):
    """Raised when a workflow violates the Fleet CI contract."""


def _reject_duplicate_keys(node: Node, path: str = "root") -> None:
    if isinstance(node, MappingNode):
        seen: set[str] = set()
        for key_node, value_node in node.value:
            if not isinstance(key_node, ScalarNode):
                raise CIContractError(f"{path} contains a non-scalar YAML key")
            key = key_node.value
            if key in seen:
                raise CIContractError(f"{path} contains duplicate YAML key {key!r}")
            seen.add(key)
            _reject_duplicate_keys(value_node, f"{path}.{key}")
    elif isinstance(node, SequenceNode):
        for index, item in enumerate(node.value):
            _reject_duplicate_keys(item, f"{path}[{index}]")


def _load_workflow(path: Path) -> Mapping[str, object]:
    text = path.read_text(encoding="utf-8")
    try:
        node = yaml.compose(text, Loader=yaml.SafeLoader)
        if node is not None:
            _reject_duplicate_keys(node, path.name)
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise CIContractError(f"{path.name} is not valid YAML: {exc}") from exc
    if node is None or not isinstance(data, Mapping):
        raise CIContractError(f"{path.name} must contain one YAML mapping")
    normalized: dict[str, object] = {}
    for raw_key, value in cast(Mapping[object, object], data).items():
        key = "on" if raw_key is True else raw_key
        if not isinstance(key, str):
            raise CIContractError(f"{path.name} contains a non-string top-level key")
        if key in normalized:
            raise CIContractError(f"{path.name} contains duplicate normalized key {key!r}")
        normalized[key] = value
    return normalized


def _mapping(value: object, field: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise CIContractError(f"{field} must be a mapping")
    return cast(Mapping[str, object], value)


def _steps(workflow: Mapping[str, object], name: str) -> list[Mapping[str, object]]:
    jobs = _mapping(workflow.get("jobs"), f"{name}.jobs")
    collected: list[Mapping[str, object]] = []
    for job_name, value in jobs.items():
        job = _mapping(value, f"{name}.jobs.{job_name}")
        raw_steps = job.get("steps")
        if not isinstance(raw_steps, list):
            raise CIContractError(f"{name}.jobs.{job_name}.steps must be a list")
        for index, step in enumerate(raw_steps):
            collected.append(_mapping(step, f"{name}.jobs.{job_name}.steps[{index}]"))
    return collected


def _validate_action_pins(workflow: Mapping[str, object], name: str) -> None:
    for step in _steps(workflow, name):
        uses = step.get("uses")
        if uses is None:
            continue
        if not isinstance(uses, str) or ACTION_PATTERN.fullmatch(uses) is None:
            raise CIContractError(f"{name} action must use an immutable 40-hex pin: {uses!r}")


def _validate_checkout_credentials(workflow: Mapping[str, object], name: str) -> None:
    # A checkout that keeps the job token in .git/config can leak it through any later
    # artifact of the workspace; no Fleet job pushes, so none needs it.
    for step in _steps(workflow, name):
        uses = step.get("uses")
        if not isinstance(uses, str) or not uses.startswith("actions/checkout@"):
            continue
        options = step.get("with")
        if not isinstance(options, Mapping) or options.get("persist-credentials") is not False:
            raise CIContractError(f"{name} checkout must set persist-credentials: false")


SCAN_SETUP_STEPS: Final = 4
"""The security job's runner hardening, checkout, Python and dependency installation."""
SCAN_RUNS_ON: Final = frozenset({"${{ !cancelled() }}", "${{ always() }}"})


def _validate_scans_always_run(workflow: Mapping[str, object]) -> None:
    # A failed scanner must not stop the later ones, or one finding hides the rest;
    # the classification and the evidence upload must run after any failure.
    jobs = _mapping(workflow.get("jobs"), "security-audit.yml.jobs")
    steps = _mapping(jobs.get("scans"), "security-audit.yml.jobs.scans").get("steps")
    if not isinstance(steps, list) or len(steps) <= SCAN_SETUP_STEPS + 2:
        raise CIContractError("security-audit.yml scans job must keep its scanner steps")
    for step in steps[SCAN_SETUP_STEPS:]:
        if not isinstance(step, Mapping) or step.get("if") not in SCAN_RUNS_ON:
            raise CIContractError(
                "every security-audit.yml scanner step must run after an earlier failure"
            )
    if any(_mapping(step, "step").get("if") != "${{ always() }}" for step in steps[-2:]):
        raise CIContractError("security-audit.yml must classify and keep the evidence always")


def _validate_scorecard_job(workflow: Mapping[str, object]) -> None:
    """Keep the Scorecard job to action steps, so scorecard.dev accepts its result.

    The Scorecard API refuses a published result from a job with any run step.
    """
    jobs = _mapping(workflow.get("jobs"), "scorecard.yml.jobs")
    scoring: list[str] = []
    for job_name, value in jobs.items():
        # The action pin check has already held every job's steps to a list of mappings.
        steps = cast(list[Mapping[str, object]], _mapping(value, "job")["steps"])
        actions = [str(step.get("uses", "")) for step in steps]
        if not any(action.startswith("ossf/scorecard-action@") for action in actions):
            continue
        scoring.append(job_name)
        if not all(actions) or any("run" in step for step in steps):
            raise CIContractError(
                f"scorecard.yml.jobs.{job_name} must use only actions, never a run step"
            )
    if len(scoring) != 1:
        raise CIContractError("scorecard.yml must run the Scorecard action in exactly one job")


def _validate_jobs(workflow: Mapping[str, object], name: str) -> None:
    """Refuse a call to another workflow, and hold the release jobs to a version tag."""
    jobs = _mapping(workflow.get("jobs"), f"{name}.jobs")
    for job_name, value in jobs.items():
        job = _mapping(value, f"{name}.jobs.{job_name}")
        if "uses" in job:
            raise CIContractError(f"{name}.jobs.{job_name} must not call another workflow")
        condition = TAG_GATED_JOBS.get((name, job_name))
        if condition is not None and job.get("if") != condition:
            raise CIContractError(f"{name}.jobs.{job_name} must run only for a version tag")


def _validate_documentation_archive(jobs: Mapping[str, object]) -> None:
    """Keep write access to gh-pages in a job that installs nothing and builds nothing."""
    for job_name, pages in AUDITED_PAGES.items():
        job = _mapping(jobs.get(job_name), f"docs.yml.jobs.{job_name}")
        # The action pin check has already held every job's steps to a list of mappings.
        steps = cast(list[Mapping[str, object]], job["steps"])
        run = "\n".join(str(step.get("run", "")) for step in steps)
        for required in (
            *AXE_BY_DIGEST,
            f'python tools/check_docs_accessibility.py audit --site "{pages}" --axe',
        ):
            if required not in run:
                raise CIContractError(f"docs.yml {job_name} job is missing: {required}")
    if _mapping(jobs["archive"], "docs.yml.jobs.archive").get("if") != ARCHIVE_CONDITION:
        raise CIContractError("docs.yml archive job must run only on request, from main")
    store = _mapping(jobs["store"], "docs.yml.jobs.store")
    if store.get("permissions") != {"contents": "write"} or store.get("needs") != "archive":
        raise CIContractError("docs.yml store job must grant only contents: write")
    if store.get("if") != "${{ needs.archive.outputs.new == 'true' }}":
        raise CIContractError("docs.yml store job must store only an audited new release")
    steps = cast(list[Mapping[str, object]], store["steps"])
    commands = [str(step["run"]) for step in steps if "run" in step]
    if (
        len(commands) != 2
        or not commands[0].startswith("python3 tools/docs_release_archive.py apply-bundle ")
        or not commands[1].endswith(" push origin HEAD:refs/heads/gh-pages")
    ):
        raise CIContractError("docs.yml store job must only check the bundle and push gh-pages")


def _validate_permissions(workflow: Mapping[str, object], name: str) -> None:
    if workflow.get("permissions") != {}:
        raise CIContractError(f"{name} must deny all permissions at workflow scope")
    jobs = _mapping(workflow.get("jobs"), f"{name}.jobs")
    for job_name, value in jobs.items():
        job = _mapping(value, f"{name}.jobs.{job_name}")
        permissions = _mapping(job.get("permissions"), f"{name}.jobs.{job_name}.permissions")
        if name == "ci.yml" and job_name == "ci-gate" and permissions == {}:
            continue
        if (name, job_name) == ("sbom.yml", "attest"):
            # Signing release provenance needs an OIDC token and the attestation store.
            if dict(permissions) != SIGNING_PERMISSIONS:
                raise CIContractError(
                    "sbom.yml attest job must grant exactly the signing permissions"
                )
            continue
        if (name, job_name) == ("docs.yml", "deploy"):
            # Publishing to GitHub Pages needs an OIDC token and the Pages write permission.
            if dict(permissions) != PAGES_PERMISSIONS:
                raise CIContractError(
                    "docs.yml deploy job must grant exactly the Pages permissions"
                )
            if job.get("if") != PAGES_CONDITION or job.get("needs") != "site":
                raise CIContractError("docs.yml deploy job must publish only main's audited site")
            continue
        if (name, job_name) == ("docs.yml", "store"):
            _validate_documentation_archive(jobs)
            continue
        if (name, job_name) == ("sbom.yml", "documentation"):
            if dict(permissions) != {"actions": "write"}:
                raise CIContractError("sbom.yml documentation job must grant only actions: write")
            continue
        if (name, job_name) == ("sbom.yml", "release"):
            # Creating the GitHub release is the only write to repository contents.
            if dict(permissions) != {"contents": "write"}:
                raise CIContractError("sbom.yml release job must grant only contents: write")
            continue
        if permissions.get("contents") != "read":
            raise CIContractError(f"{name}.jobs.{job_name} must grant only explicit read access")
        allowed = {"contents"}
        if (name, job_name) == ("scorecard.yml", "analysis"):
            # The results go to code scanning, and the signed score to api.scorecard.dev.
            allowed |= {"security-events", "id-token"}
            if permissions.get("security-events") != "write":
                raise CIContractError("scorecard.yml must grant security-events: write")
            if permissions.get("id-token") != "write":
                raise CIContractError("scorecard.yml must grant id-token: write")
        if (name, job_name) == ("ci.yml", "coverage-report"):
            # Codecov accepts the job's OIDC token; the repository holds no upload token.
            allowed |= {"id-token"}
        if name == "actions-history-audit.yml":
            # The audit lists main's workflow runs; it reads them and writes nothing.
            allowed |= {"actions"}
            if permissions.get("actions") != "read":
                raise CIContractError("actions-history-audit.yml must grant actions: read")
        if name == "codeql.yml":
            # In a private repository the analysis upload reads its own workflow run.
            allowed |= {"security-events", "actions"}
            if permissions.get("security-events") != "write":
                raise CIContractError("codeql.yml must grant security-events: write")
            if permissions.get("actions") != "read":
                raise CIContractError("codeql.yml must grant actions: read")
        if set(permissions) != allowed:
            raise CIContractError(
                f"{name}.jobs.{job_name} has unexpected permissions: {sorted(permissions)}"
            )


def _validate_runners(workflow: Mapping[str, object], name: str) -> None:
    """Refuse a self-hosted runner in every job: the repository is public.

    Everything but the steps is read, so a label reached through a matrix is
    refused too, while a step may still name self-hosted runners, as the
    release verification does when it refuses provenance built on one.
    """
    jobs = _mapping(workflow.get("jobs"), f"{name}.jobs")
    for job_name, value in jobs.items():
        job = _mapping(value, f"{name}.jobs.{job_name}")
        settings = {key: setting for key, setting in job.items() if key != "steps"}
        if "self-hosted" in json.dumps(settings, default=str):
            raise CIContractError(f"{name}.jobs.{job_name} must not use a self-hosted runner")


def _validate_dependency_installs(workflow: Mapping[str, object], name: str) -> None:
    for step in _steps(workflow, name):
        run = step.get("run")
        if not isinstance(run, str) or "pip install" not in run or " -r " not in run:
            continue
        if "--require-hashes" not in run:
            raise CIContractError(f"{name} dependency installs must use --require-hashes")
        if "for attempt in 1 2 3" not in run:
            raise CIContractError(f"{name} dependency installs must use the bounded retry contract")
    text = "\n".join(str(step.get("run", "")) for step in _steps(workflow, name) if "run" in step)
    for line in text.splitlines():
        if "for attempt" in line and "1 2 3" not in line:
            raise CIContractError(f"{name} contains an unbounded or non-standard retry loop")


FUZZ_IMAGE: Final = re.compile(
    r"^FROM gcr\.io/oss-fuzz-base/base-builder-python@sha256:[0-9a-f]{64}$", re.MULTILINE
)
"""The ClusterFuzzLite build image, named by digest so a moved tag cannot change it."""


def _validate_fuzz_build(root: Path) -> None:
    """Hold the ClusterFuzzLite image to a digest and its installs to the hash lock."""
    build = root / ".clusterfuzzlite"
    try:
        dockerfile = (build / "Dockerfile").read_text(encoding="utf-8")
        script = (build / "build.sh").read_text(encoding="utf-8")
    except OSError:
        raise CIContractError("the ClusterFuzzLite Dockerfile and build.sh are required") from None
    instructions = [line for line in dockerfile.splitlines() if line and not line.startswith("#")]
    images = [line for line in instructions if line.startswith("FROM ")]
    if len(images) != 1 or not FUZZ_IMAGE.search(images[0]):
        raise CIContractError("the ClusterFuzzLite image must be one builder pinned by digest")
    if any(line.startswith(("RUN ", "ADD ")) for line in instructions):
        raise CIContractError("the ClusterFuzzLite image may only copy the checkout")
    for line in script.splitlines():
        if "pip install" in line and "--require-hashes" not in line:
            raise CIContractError("ClusterFuzzLite installs must use --require-hashes")


def validate_ci_contract(root: Path) -> None:
    """Validate every required workflow and the shared security invariants.

    Parameters
    ----------
    root : Path
        Fleet repository whose workflow directory holds exactly the registered workflows.

    Raises
    ------
    CIContractError
        If required commands, permissions, immutable inputs or complete gates differ.
    OSError
        If a required workflow cannot be read.
    """
    workflow_dir = root / ".github" / "workflows"
    unregistered = sorted(
        entry.name for entry in workflow_dir.iterdir() if entry.name not in REQUIRED_WORKFLOWS
    )
    if unregistered:
        # A workflow the contract does not name would run unchecked.
        raise CIContractError(f"unregistered workflow escapes the contract: {unregistered}")
    for filename, markers in REQUIRED_WORKFLOWS.items():
        path = workflow_dir / filename
        if path.is_symlink() or not path.is_file():
            raise CIContractError(f"required workflow is missing or unsafe: {filename}")
        text = path.read_text(encoding="utf-8")
        for forbidden in FORBIDDEN_TEXT:
            if forbidden in FORBIDDEN_TEXT_EXCEPTIONS.get(filename, ()):
                continue
            if forbidden.lower() in text.lower():
                raise CIContractError(f"{filename} contains forbidden text {forbidden!r}")
        for marker in markers:
            if marker not in text:
                raise CIContractError(f"{filename} is missing required command {marker!r}")

        workflow = _load_workflow(path)
        triggers = _mapping(workflow.get("on"), f"{filename}.on")
        if filename in DEFAULT_BRANCH_WORKFLOWS:
            if "push" not in triggers or "pull_request" in triggers:
                raise CIContractError(f"{filename} must run on push and never on pull_request")
        elif filename in SCHEDULED_WORKFLOWS:
            if "push" in triggers or "pull_request" in triggers:
                raise CIContractError(f"{filename} must never run on push or pull_request")
            if "schedule" not in triggers or "workflow_dispatch" not in triggers:
                raise CIContractError(f"{filename} must run on a schedule and on dispatch")
        elif filename in PULL_REQUEST_ONLY_WORKFLOWS:
            if "pull_request" not in triggers or "push" in triggers:
                raise CIContractError(f"{filename} must run on pull_request and never on push")
            if "schedule" in triggers:
                # A scheduled run has no pull request to review.
                raise CIContractError(f"{filename} must not run on a schedule")
        elif "pull_request" not in triggers or "push" not in triggers:
            raise CIContractError(f"{filename} must run on push and pull_request")
        concurrency = _mapping(workflow.get("concurrency"), f"{filename}.concurrency")
        cancel = concurrency.get("cancel-in-progress")
        if filename in CONCURRENCY:
            if cancel != CONCURRENCY[filename]:
                raise CIContractError(f"{filename} must never cancel a run that publishes")
        elif cancel not in (True, "true"):
            raise CIContractError(f"{filename} must cancel superseded runs")
        _validate_jobs(workflow, filename)
        _validate_action_pins(workflow, filename)
        _validate_checkout_credentials(workflow, filename)
        if filename == "security-audit.yml":
            _validate_scans_always_run(workflow)
        if filename == "scorecard.yml":
            _validate_scorecard_job(workflow)
        _validate_permissions(workflow, filename)
        _validate_runners(workflow, filename)
        _validate_dependency_installs(workflow, filename)
        if filename == "ci.yml":
            try:
                validate_shard_workflow(workflow)
            except ValueError as exc:
                raise CIContractError(f"ci.yml shard contract: {exc}") from exc
    _validate_fuzz_build(root)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", default=Path.cwd(), type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Validate the repository CI contract and return a shell status.

    Parameters
    ----------
    argv : sequence of str, optional
        Command arguments, defaulting to the actual process arguments.

    Returns
    -------
    int
        Zero for the maintained contract; one on refusal or unreadable input.
    """
    root = _parser().parse_args(argv).root.resolve()
    try:
        validate_ci_contract(root)
    except (CIContractError, OSError) as exc:
        print(f"CI contract: FAIL: {exc}", file=sys.stderr)
        return 1
    print("CI contract: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
