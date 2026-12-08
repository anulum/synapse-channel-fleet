# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — one Fleet version across every place that names it
"""Keep every file that names the current Fleet version on the same version.

A release bumps the version in several places. Before this test, the security
policy kept naming an older supported line for two releases, because nothing
compared it with the package version.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import synapse_fleet

ROOT = Path(__file__).parents[1]


def _project_version() -> str:
    """Return the version declared in ``pyproject.toml``."""
    with (ROOT / "pyproject.toml").open("rb") as handle:
        version = tomllib.load(handle)["project"]["version"]
    assert isinstance(version, str)
    return version


def _one_match(pattern: str, path: Path) -> str:
    """Return the single version that ``pattern`` captures in ``path``."""
    found = re.findall(pattern, path.read_text(encoding="utf-8"))
    assert len(found) == 1, (path.name, found)
    return str(found[0])


def test_package_manifest_and_docs_name_the_project_version() -> None:
    """The package, its manifest, the security policy, the runbook and the citation files agree."""
    version = _project_version()
    manifest = json.loads((ROOT / "src/synapse_fleet/core_compatibility.json").read_text())

    assert synapse_fleet.__version__ == version
    assert manifest["fleet_version"] == version
    assert _one_match(r"The current `([0-9.]+)` enterprise line", ROOT / "SECURITY.md") == version
    assert (
        _one_match(r"Fleet `([0-9.]+)` is", ROOT / "docs/cross-hub-dependency-unblock.md")
        == version
    )
    assert _one_match(r"(?m)^version: ([0-9.]+)$", ROOT / "CITATION.cff") == version
    assert json.loads((ROOT / ".zenodo.json").read_text(encoding="utf-8"))["version"] == version


def test_the_changelog_dates_the_project_version_first() -> None:
    """The newest dated release heading below ``[Unreleased]`` is the project version."""
    headings = re.findall(
        r"^## \[([^\]]+)\]", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.M
    )
    assert headings[0] == "Unreleased"
    assert headings[1] == _project_version()
