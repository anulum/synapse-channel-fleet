# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — workflow contract tests
"""Reject unsafe workflow structure, dependency commands and missing domain gates."""

from __future__ import annotations

import importlib.util
import shutil
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).parents[1]


def _load_tool(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


TOOL = _load_tool("check_ci_contract")
CIContractError = TOOL.CIContractError
validate_ci_contract = TOOL.validate_ci_contract


def _workflow_copy(tmp_path: Path) -> Path:
    target = tmp_path / "repo"
    shutil.copytree(ROOT / ".github" / "workflows", target / ".github" / "workflows")
    return target


def _replace(root: Path, filename: str, old: str, new: str) -> None:
    path = root / ".github" / "workflows" / filename
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def test_live_workflows_satisfy_the_ci_contract() -> None:
    """Accept the actual maintained workflows under the production contract."""
    validate_ci_contract(ROOT)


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
    ci.write_text(
        ci.read_text(encoding="utf-8").replace("--require-hashes ", ""),
        encoding="utf-8",
    )
    with pytest.raises(CIContractError, match="require-hashes"):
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
    supply = root / ".github" / "workflows" / "supply-chain.yml"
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
            "pytest --cov --cov-fail-under=93",
            "pytest --cov --cov-fail-under=92",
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
            "python -m pytest -q tests/test_journal_checkpoint_platforms.py",
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            "python -m pytest -q tests/test_licence_portable_inputs.py",
            "true",
            "missing required command",
        ),
        ("ci.yml", "-W error::ResourceWarning", "", "missing required command"),
        (
            "ci.yml",
            "python -m pytest -q tests/test_otel_receipt_pressure_platforms.py",
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            "python -m pytest -q tests/test_otel_receipt_platforms.py",
            "true",
            "missing required command",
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
            "python -m pytest -q tests/test_journal_retention_plan_platforms.py",
            "",
            "missing required command",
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
            "python -m pytest -q tests/test_safe_input_name_platforms.py",
            "",
            "missing required command",
        ),
        (
            "ci.yml",
            'export COVERAGE_FILE="${RUNNER_TEMP}/fleet-ci-tools.coverage"',
            "",
            "missing required command",
        ),
        (
            "ci.yml",
            "python -m pytest -q tests/test_maintenance_preview_platforms.py "
            "tests/test_maintenance_live_platforms.py",
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            "python -m pytest -q tests/test_journal_lock_platforms.py",
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            "mypy --strict tests/test_cli_without_posix_locks.py",
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            "python -m pytest -q tests/test_cli_without_posix_locks.py",
            "true",
            "missing required command",
        ),
        (
            "ci.yml",
            "-W error::pytest.PytestUnraisableExceptionWarning",
            "",
            "missing required command",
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
                "392307d22300de8b5986851a12d9176dfc0fc073e65bf6523ebd7dcbeb23564e"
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
            (
                "mypy --strict tools/*.py "
                "tests/test_{build_provenance_input,check_action_pins,"
                "check_ci_contract,check_commit_trailers,check_licence_boundary,hook_python,repack_sdist}.py"
            ),
            "mypy --strict tools/*.py",
            "missing required command",
        ),
        (
            "security.yml",
            "run: python tools/check_action_pins.py .",
            "run: python -V",
            "missing required command",
        ),
        (
            "security.yml",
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
            "      security-events: write\n",
            "",
            "security-events",
        ),
        (
            "codeql.yml",
            "      security-events: write\n",
            "      security-events: write\n      actions: read\n",
            "unexpected permissions",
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
        "run: python -m pip install --disable-pip-version-check --no-deps .",
        "run: |\n          for attempt in 1 2 4; do echo retry; done\n"
        "          python -m pip install --disable-pip-version-check --no-deps .",
    )
    with pytest.raises(CIContractError, match="non-standard retry"):
        validate_ci_contract(root)


def test_yaml_loader_and_shape_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject malformed mappings, duplicate keys and invalid nested workflow shapes."""
    invalid = tmp_path / "invalid.yml"
    invalid.write_text("[", encoding="utf-8")
    with pytest.raises(CIContractError, match="valid YAML"):
        TOOL._load_workflow(invalid)

    scalar = tmp_path / "scalar.yml"
    scalar.write_text("[]\n", encoding="utf-8")
    with pytest.raises(CIContractError, match="one YAML mapping"):
        TOOL._load_workflow(scalar)

    numeric_key = tmp_path / "numeric.yml"
    numeric_key.write_text("1: value\n", encoding="utf-8")
    with pytest.raises(CIContractError, match="non-string"):
        TOOL._load_workflow(numeric_key)

    normalized_duplicate = tmp_path / "normalized-duplicate.yml"
    normalized_duplicate.write_text("on: {}\n", encoding="utf-8")
    monkeypatch.setattr(TOOL.yaml, "safe_load", lambda _text: {True: {}, "on": {}})
    with pytest.raises(CIContractError, match="duplicate normalized key"):
        TOOL._load_workflow(normalized_duplicate)

    with pytest.raises(CIContractError, match="must be a mapping"):
        TOOL._mapping(None, "field")
    with pytest.raises(CIContractError, match="steps must be a list"):
        TOOL._steps({"jobs": {"job": {"steps": "bad"}}}, "test.yml")
    with pytest.raises(CIContractError, match=r"steps\[0\] must be a mapping"):
        TOOL._steps({"jobs": {"job": {"steps": [None]}}}, "test.yml")

    node = TOOL.yaml.compose("? [a, b]\n: value\n", Loader=TOOL.yaml.BaseLoader)
    assert node is not None
    with pytest.raises(CIContractError, match="non-scalar YAML key"):
        TOOL._reject_duplicate_keys(node)


def test_cli_reports_pass_and_failure(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Expose both valid and invalid workflow verdicts through the registered tool CLI."""
    assert TOOL.main([str(ROOT)]) == 0
    assert "PASS" in capsys.readouterr().out

    root = _workflow_copy(tmp_path)
    (root / ".github" / "workflows" / "ci.yml").unlink()
    assert TOOL.main([str(root)]) == 1
    assert "FAIL" in capsys.readouterr().err
