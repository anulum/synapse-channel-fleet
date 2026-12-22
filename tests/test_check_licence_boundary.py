# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — proprietary distribution boundary tests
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


TOOL = _load_tool("check_licence_boundary")
LicenceBoundaryError = TOOL.LicenceBoundaryError
validate_licence_boundary = TOOL.validate_licence_boundary


def _boundary_copy(tmp_path: Path) -> Path:
    target = tmp_path / "repo"
    target.mkdir(parents=True)
    shutil.copy2(ROOT / "pyproject.toml", target / "pyproject.toml")
    shutil.copy2(ROOT / "README.md", target / "README.md")
    shutil.copy2(ROOT / "LICENSE", target / "LICENSE")
    shutil.copy2(ROOT / "SECURITY.md", target / "SECURITY.md")
    shutil.copy2(ROOT / "REUSE.toml", target / "REUSE.toml")
    shutil.copytree(ROOT / "LICENSES", target / "LICENSES")
    shutil.copytree(ROOT / ".github" / "workflows", target / ".github" / "workflows")
    return target


def _replace(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def test_live_repository_retains_the_private_distribution_boundary() -> None:
    validate_licence_boundary(ROOT)


def test_runtime_uses_the_native_toml_backend() -> None:
    """Python 3.11 and newer parse the licence metadata with the standard library."""
    assert TOOL.tomllib.__name__ == "tomllib"


def test_boundary_rejects_public_metadata(tmp_path: Path) -> None:
    root = _boundary_copy(tmp_path)
    metadata = root / "pyproject.toml"
    metadata.write_text(
        metadata.read_text(encoding="utf-8").replace(
            '"Private :: Do Not Upload",\n',
            "",
        ),
        encoding="utf-8",
    )

    with pytest.raises(LicenceBoundaryError, match="no-upload"):
        validate_licence_boundary(root)


def test_boundary_rejects_public_delivery_permissions(tmp_path: Path) -> None:
    root = _boundary_copy(tmp_path)
    # sbom.yml's tag-gated release job may write contents; no other workflow may.
    workflow = root / ".github" / "workflows" / "ci.yml"
    workflow.write_text(
        workflow.read_text(encoding="utf-8").replace(
            "contents: read",
            "contents: write",
            1,
        ),
        encoding="utf-8",
    )

    with pytest.raises(LicenceBoundaryError, match="public delivery"):
        validate_licence_boundary(root)


@pytest.mark.parametrize(
    ("workflow", "line"),
    [
        ("ci.yml", "      - run: gh release create v0.0.0\n"),
        ("docs.yml", "      - run: gh release upload v0.0.0 dist/x.whl\n"),
        ("codeql.yml", "      - run: echo 'id-token: write'\n"),
        ("licence.yml", "      - run: echo 'contents: write'\n"),
        ("sbom.yml", "      - uses: pypa/gh-action-pypi-publish@" + "0" * 40 + "\n"),
        ("sbom.yml", "      - run: twine upload dist/*\n"),
        ("sbom.yml", "      - run: echo 'packages: write'\n"),
        ("scorecard.yml", "      - run: gh release create v0.0.0\n"),
    ],
    ids=[
        "release-in-ci",
        "release-in-docs",
        "oidc-in-codeql",
        "write-in-licence",
        "pypi-in-release",
        "twine-in-release",
        "packages-in-release",
        "release-in-scorecard",
    ],
)
def test_release_and_signing_capabilities_stay_in_their_workflows(
    tmp_path: Path, workflow: str, line: str
) -> None:
    """GitHub release and OIDC only where named; a package index nowhere, not even in a release."""
    validate_licence_boundary(ROOT)
    root = _boundary_copy(tmp_path)
    path = root / ".github" / "workflows" / workflow
    text = path.read_text(encoding="utf-8")
    path.write_text(text.rstrip("\n") + "\n" + line, encoding="utf-8")

    with pytest.raises(LicenceBoundaryError, match="public delivery"):
        validate_licence_boundary(root)


def test_the_readme_keeps_the_package_index_refusal(tmp_path: Path) -> None:
    root = _boundary_copy(tmp_path)
    _replace(root / "README.md", "never on public PyPI", "on PyPI")

    with pytest.raises(LicenceBoundaryError, match="never on public PyPI"):
        validate_licence_boundary(root)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        (
            'license = "LicenseRef-SYNAPSE-Enterprise"',
            'license = "MIT"',
            "project.license",
        ),
        (
            '"Private :: Do Not Upload",',
            "1,",
            "string list",
        ),
        (
            '"Private :: Do Not Upload",\n',
            "",
            "no-upload",
        ),
        (
            'license-files = ["LICENSE", "LICENSES/*.txt"]',
            'license-files = ["LICENSE"]',
            "license-files",
        ),
    ],
)
def test_boundary_rejects_metadata_regressions(
    tmp_path: Path,
    old: str,
    new: str,
    message: str,
) -> None:
    root = _boundary_copy(tmp_path)
    _replace(root / "pyproject.toml", old, new)

    with pytest.raises(LicenceBoundaryError, match=message):
        validate_licence_boundary(root)


def test_boundary_rejects_bad_metadata_shapes(tmp_path: Path) -> None:
    with pytest.raises(LicenceBoundaryError, match="must be a TOML table"):
        TOOL._mapping(None, "project")

    root = _boundary_copy(tmp_path)
    _replace(root / "pyproject.toml", "[project]\n", "[not-project]\n")
    with pytest.raises(LicenceBoundaryError, match="project.license"):
        validate_licence_boundary(root)

    root = _boundary_copy(tmp_path / "second")
    (root / "pyproject.toml").write_text("[project\n", encoding="utf-8")
    with pytest.raises(LicenceBoundaryError, match="cannot parse"):
        validate_licence_boundary(root)

    root = _boundary_copy(tmp_path / "third")
    (root / "pyproject.toml").unlink()
    with pytest.raises(LicenceBoundaryError, match="cannot parse"):
        validate_licence_boundary(root)


def test_boundary_rejects_missing_empty_and_unmarked_files(tmp_path: Path) -> None:
    root = _boundary_copy(tmp_path)
    (root / "LICENSE").unlink()
    with pytest.raises(LicenceBoundaryError, match="missing or unsafe"):
        validate_licence_boundary(root)

    root = _boundary_copy(tmp_path / "second")
    (root / "LICENSE").write_text("", encoding="utf-8")
    with pytest.raises(LicenceBoundaryError, match="empty"):
        validate_licence_boundary(root)

    root = _boundary_copy(tmp_path / "third")
    _replace(root / "README.md", "Not open\nsource", "source available")
    with pytest.raises(LicenceBoundaryError, match="proprietary phrase"):
        validate_licence_boundary(root)


def test_boundary_requires_a_workflow(tmp_path: Path) -> None:
    root = _boundary_copy(tmp_path)
    shutil.rmtree(root / ".github" / "workflows")
    (root / ".github" / "workflows").mkdir()

    with pytest.raises(LicenceBoundaryError, match="at least one workflow"):
        validate_licence_boundary(root)


def test_boundary_requires_security_policy_and_valid_reuse_toml(tmp_path: Path) -> None:
    root = _boundary_copy(tmp_path / "missing-security")
    (root / "SECURITY.md").unlink()
    with pytest.raises(LicenceBoundaryError, match="missing or unsafe"):
        validate_licence_boundary(root)

    root = _boundary_copy(tmp_path / "empty-security")
    (root / "SECURITY.md").write_text("   \n", encoding="utf-8")
    with pytest.raises(LicenceBoundaryError, match="empty"):
        validate_licence_boundary(root)

    root = _boundary_copy(tmp_path / "missing-reuse")
    (root / "REUSE.toml").unlink()
    with pytest.raises(LicenceBoundaryError, match="missing or unsafe"):
        validate_licence_boundary(root)

    root = _boundary_copy(tmp_path / "symlink-reuse")
    target = tmp_path / "other-reuse.toml"
    target.write_text((ROOT / "REUSE.toml").read_text(encoding="utf-8"), encoding="utf-8")
    (root / "REUSE.toml").unlink()
    (root / "REUSE.toml").symlink_to(target)
    with pytest.raises(LicenceBoundaryError, match="missing or unsafe"):
        validate_licence_boundary(root)

    root = _boundary_copy(tmp_path / "string-path-reuse")
    (root / "REUSE.toml").write_text(
        "version = 1\n"
        "[[annotations]]\n"
        'path = "**"\n'
        'precedence = "closest"\n'
        'SPDX-License-Identifier = "LicenseRef-SYNAPSE-Enterprise"\n',
        encoding="utf-8",
    )
    validate_licence_boundary(root)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("[broken\n", "cannot parse"),
        ("version = 2\n", "version must equal integer 1"),
        ("version = true\n", "version must equal integer 1"),
        ("version = 1\n", "at least one annotation"),
        ("version = 1\nannotations = []\n", "at least one annotation"),
        ("version = 1\nannotations = ['bad']\n", "must be a TOML table"),
        (
            'version = 1\n[[annotations]]\npath = ""\nprecedence = "closest"\n'
            'SPDX-License-Identifier = "LicenseRef-SYNAPSE-Enterprise"\n',
            "non-empty string or string list",
        ),
        (
            'version = 1\n[[annotations]]\npath = []\nprecedence = "closest"\n'
            'SPDX-License-Identifier = "LicenseRef-SYNAPSE-Enterprise"\n',
            "non-empty string or string list",
        ),
        (
            'version = 1\n[[annotations]]\npath = ["**"]\nprecedence = "override"\n'
            'SPDX-License-Identifier = "LicenseRef-SYNAPSE-Enterprise"\n',
            "override precedence",
        ),
        (
            'version = 1\n[[annotations]]\npath = ["**"]\nprecedence = "aggregate"\n'
            'SPDX-License-Identifier = "LicenseRef-SYNAPSE-Enterprise"\n',
            "must equal 'closest'",
        ),
        (
            'version = 1\n[[annotations]]\npath = ["**"]\nprecedence = "closest"\n'
            'SPDX-License-Identifier = "MIT"\n',
            "SPDX-License-Identifier must equal LicenseRef-SYNAPSE-Enterprise",
        ),
    ],
)
def test_boundary_rejects_invalid_reuse_toml_variants(
    tmp_path: Path,
    content: str,
    message: str,
) -> None:
    root = _boundary_copy(tmp_path)
    (root / "REUSE.toml").write_text(content, encoding="utf-8")
    with pytest.raises(LicenceBoundaryError, match=message):
        validate_licence_boundary(root)


def test_cli_reports_pass_and_failure(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert TOOL.main([str(ROOT)]) == 0
    assert "PASS" in capsys.readouterr().out

    root = _boundary_copy(tmp_path)
    (root / "LICENSE").unlink()
    assert TOOL.main([str(root)]) == 1
    assert "FAIL" in capsys.readouterr().err
