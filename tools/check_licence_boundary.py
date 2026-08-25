# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — private licence and no-publication boundary validator
"""Validate Fleet's proprietary metadata and fail-closed publication boundary."""

from __future__ import annotations

import argparse
import importlib
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final, Protocol, cast


class _TomlBackend(Protocol):
    def loads(self, source: str, /) -> dict[str, object]: ...


try:
    tomllib = cast(_TomlBackend, importlib.import_module("tomllib"))
except ModuleNotFoundError:  # pragma: no cover - version-specific fallback
    tomllib = cast(_TomlBackend, importlib.import_module("tomli"))

LICENCE_ID: Final = "LicenseRef-SYNAPSE-Enterprise"
FORBIDDEN_WORKFLOW_PATTERNS: Final = (
    re.compile(r"pypa/gh-action-pypi-publish", re.IGNORECASE),
    re.compile(r"\btwine\s+upload\b", re.IGNORECASE),
    re.compile(r"\bgh\s+release\b", re.IGNORECASE),
    re.compile(r"\bid-token\s*:\s*write\b", re.IGNORECASE),
    re.compile(r"\bpackages\s*:\s*write\b", re.IGNORECASE),
    re.compile(r"\bcontents\s*:\s*write\b", re.IGNORECASE),
)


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


def validate_licence_boundary(root: Path) -> None:
    """Require proprietary package metadata and prohibit public release workflows."""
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
    )
    for path in required_files:
        if path.is_symlink() or not path.is_file():
            raise LicenceBoundaryError(
                f"required licence boundary file is missing or unsafe: {path}"
            )
        if not path.read_text(encoding="utf-8").strip():
            raise LicenceBoundaryError(f"required licence boundary file is empty: {path}")

    readme = (root / "README.md").read_text(encoding="utf-8")
    normalized_readme = " ".join(re.sub(r"[*_`]", "", readme).split())
    required_readme_phrases = (
        "Not open source",
        "Distributed as a private wheel, never",
        "public PyPI",
    )
    for phrase in required_readme_phrases:
        if phrase not in normalized_readme:
            raise LicenceBoundaryError(f"README must retain proprietary phrase: {phrase!r}")

    workflows = sorted((root / ".github" / "workflows").glob("*.y*ml"))
    if not workflows:
        raise LicenceBoundaryError("at least one workflow must exist")
    for workflow in workflows:
        text = workflow.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_WORKFLOW_PATTERNS:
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
