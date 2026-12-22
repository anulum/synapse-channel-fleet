# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — proprietary licence and no-package-index boundary validator
"""Validate Fleet's proprietary metadata and fail-closed publication boundary.

Fleet is never uploaded to PyPI or any other package index. A signed version
tag may become a GitHub release with signed provenance, and only the release
and signing workflows may hold the capabilities that needs.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final, cast

LICENCE_ID: Final = "LicenseRef-SYNAPSE-Enterprise"
FORBIDDEN_WORKFLOW_PATTERNS: Final = (
    re.compile(r"pypa/gh-action-pypi-publish", re.IGNORECASE),
    re.compile(r"\btwine\s+upload\b", re.IGNORECASE),
    re.compile(r"\bpackages\s*:\s*write\b", re.IGNORECASE),
)
"""Capabilities no workflow may hold: publication to a package index or registry."""
RELEASE_WORKFLOW: Final = "sbom.yml"
SCOPED_WORKFLOW_PATTERNS: Final = (
    (re.compile(r"\bgh\s+release\b", re.IGNORECASE), frozenset({RELEASE_WORKFLOW})),
    (
        re.compile(r"\bcontents\s*:\s*write\b", re.IGNORECASE),
        frozenset({RELEASE_WORKFLOW, "docs.yml"}),
    ),
    (
        re.compile(r"\bid-token\s*:\s*write\b", re.IGNORECASE),
        frozenset({RELEASE_WORKFLOW, "scorecard.yml", "docs.yml", "ci.yml"}),
    ),
)
"""Capabilities only the named workflows may hold.

Only the tag-gated release job of ``sbom.yml`` creates the GitHub release. Besides it,
only the job of ``docs.yml`` that keeps the documentation of a release on the
``gh-pages`` branch writes repository contents. An OIDC token signs release provenance in
``sbom.yml`` and the published OpenSSF Scorecard result in ``scorecard.yml``, deploys
the documentation site to GitHub Pages in ``docs.yml``, and proves the coverage upload
to Codecov in ``ci.yml``; none of these publishes a package.
"""


class LicenceBoundaryError(ValueError):
    """Raised when repository metadata could permit public distribution."""


def _mapping(value: object, field: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise LicenceBoundaryError(f"{field} must be a TOML table")
    return cast(Mapping[str, object], value)


def _string_list(value: object, field: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise LicenceBoundaryError(f"{field} must be a string list")
    return cast(list[str], value)


def _validate_reuse_toml(reuse_path: Path) -> None:
    """Require REUSE.toml v1 using closest precedence and the enterprise licence only."""
    try:
        document = tomllib.loads(reuse_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LicenceBoundaryError(f"cannot parse {reuse_path}: {exc}") from exc
    version = document.get("version")
    if type(version) is not int or version != 1:
        raise LicenceBoundaryError("REUSE.toml version must equal integer 1")
    annotations = document.get("annotations")
    if not isinstance(annotations, list) or not annotations:
        raise LicenceBoundaryError("REUSE.toml must declare at least one annotation table")
    for index, raw_entry in enumerate(annotations):
        entry = _mapping(raw_entry, f"REUSE.toml annotations[{index}]")
        raw_path = entry.get("path")
        valid_str_path = isinstance(raw_path, str) and bool(raw_path.strip())
        valid_list_path = (
            isinstance(raw_path, list)
            and bool(raw_path)
            and all(isinstance(item, str) and bool(item.strip()) for item in raw_path)
        )
        if not (valid_str_path or valid_list_path):
            raise LicenceBoundaryError(
                f"REUSE.toml annotations[{index}].path must be a non-empty string or string list"
            )
        precedence = entry.get("precedence")
        if precedence == "override":
            raise LicenceBoundaryError(
                f"REUSE.toml annotations[{index}] must not use override precedence"
            )
        if precedence != "closest":
            raise LicenceBoundaryError(
                f"REUSE.toml annotations[{index}].precedence must equal 'closest'"
            )
        if entry.get("SPDX-License-Identifier") != LICENCE_ID:
            raise LicenceBoundaryError(
                f"REUSE.toml annotations[{index}].SPDX-License-Identifier must equal {LICENCE_ID}"
            )


def validate_licence_boundary(root: Path) -> None:
    """Require proprietary package metadata and prohibit package-index publication."""
    metadata_path = root / "pyproject.toml"
    try:
        metadata = tomllib.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LicenceBoundaryError(f"cannot parse {metadata_path}: {exc}") from exc
    project = _mapping(metadata.get("project"), "project")

    if project.get("license") != LICENCE_ID:
        raise LicenceBoundaryError(f"project.license must equal {LICENCE_ID}")
    classifiers = _string_list(project.get("classifiers"), "project.classifiers")
    if "Private :: Do Not Upload" not in classifiers:
        raise LicenceBoundaryError("project must retain the private no-upload classifier")
    licence_files = _string_list(project.get("license-files"), "project.license-files")
    if set(licence_files) != {"LICENSE", "LICENSES/*.txt"}:
        raise LicenceBoundaryError("project.license-files must bind LICENSE and LICENSES/*.txt")

    required_files = (
        root / "LICENSE",
        root / "LICENSES" / f"{LICENCE_ID}.txt",
        root / "README.md",
        root / "SECURITY.md",
        root / "REUSE.toml",
    )
    for path in required_files:
        if path.is_symlink() or not path.is_file():
            raise LicenceBoundaryError(
                f"required licence boundary file is missing or unsafe: {path}"
            )
        if not path.read_text(encoding="utf-8").strip():
            raise LicenceBoundaryError(f"required licence boundary file is empty: {path}")

    _validate_reuse_toml(root / "REUSE.toml")

    readme = (root / "README.md").read_text(encoding="utf-8")
    normalized_readme = " ".join(re.sub(r"[*_`]", "", readme).split())
    required_readme_phrases = (
        "Not open source",
        "never on public PyPI",
    )
    for phrase in required_readme_phrases:
        if phrase not in normalized_readme:
            raise LicenceBoundaryError(f"README must retain proprietary phrase: {phrase!r}")

    workflows = sorted((root / ".github" / "workflows").glob("*.y*ml"))
    if not workflows:
        raise LicenceBoundaryError("at least one workflow must exist")
    for workflow in workflows:
        text = workflow.read_text(encoding="utf-8")
        scoped = (
            pattern for pattern, allowed in SCOPED_WORKFLOW_PATTERNS if workflow.name not in allowed
        )
        for pattern in (*FORBIDDEN_WORKFLOW_PATTERNS, *scoped):
            if pattern.search(text):
                raise LicenceBoundaryError(
                    f"public delivery capability is forbidden in {workflow}: {pattern.pattern}"
                )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", default=Path.cwd(), type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Validate the repository boundary and return a shell status."""
    root = _parser().parse_args(argv).root.resolve()
    try:
        validate_licence_boundary(root)
    except LicenceBoundaryError as exc:
        print(f"licence boundary: FAIL: {exc}", file=sys.stderr)
        return 1
    print("licence boundary: PASS")
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised by CI as a script
    raise SystemExit(main())
