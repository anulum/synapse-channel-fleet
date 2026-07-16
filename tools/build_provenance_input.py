# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — deterministic unsigned SLSA provenance input
"""Build a bounded, deterministic SLSA provenance statement input."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Final

MAX_ARTIFACT_BYTES: Final = 1_073_741_824
MAX_TEXT_LENGTH: Final = 512
SHA256_PATTERN: Final = re.compile(r"^[0-9a-f]{64}$")
SOURCE_SHA_PATTERN: Final = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


class ProvenanceInputError(ValueError):
    """Raised when provenance input is unsafe or internally inconsistent."""


def _bounded_text(value: str, field: str) -> str:
    if not value or len(value) > MAX_TEXT_LENGTH:
        raise ProvenanceInputError(f"{field} must contain 1..{MAX_TEXT_LENGTH} characters")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ProvenanceInputError(f"{field} must not contain control characters")
    return value


def _sha256_file(path: Path) -> tuple[str, int]:
    if path.is_symlink() or not path.is_file():
        raise ProvenanceInputError(f"artifact must be a regular non-symlink file: {path}")
    size = path.stat().st_size
    if size > MAX_ARTIFACT_BYTES:
        raise ProvenanceInputError(f"artifact exceeds {MAX_ARTIFACT_BYTES} bytes: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest(), size


def _subjects(paths: Sequence[Path]) -> list[dict[str, object]]:
    if not paths:
        raise ProvenanceInputError("at least one artifact is required")
    subjects: list[dict[str, object]] = []
    names: set[str] = set()
    for path in paths:
        name = path.name
        if name in names:
            raise ProvenanceInputError(f"artifact basenames must be unique: {name}")
        names.add(name)
        digest, size = _sha256_file(path)
        subjects.append(
            {
                "name": name,
                "digest": {"sha256": digest},
                "annotations": {"size": size},
            }
        )
    return sorted(subjects, key=lambda subject: str(subject["name"]))


def build_statement(
    *,
    repository: str,
    source_ref: str,
    source_sha: str,
    workflow_ref: str,
    runner_os: str,
    python_version: str,
    core_version: str,
    core_wheel_sha256: str,
    artifacts: Sequence[Path],
) -> dict[str, object]:
    """Return one deterministic, unsigned in-toto/SLSA provenance statement."""
    repository = _bounded_text(repository, "repository")
    source_ref = _bounded_text(source_ref, "source ref")
    workflow_ref = _bounded_text(workflow_ref, "workflow ref")
    runner_os = _bounded_text(runner_os, "runner OS")
    python_version = _bounded_text(python_version, "Python version")
    core_version = _bounded_text(core_version, "Core version")
    if SOURCE_SHA_PATTERN.fullmatch(source_sha) is None:
        raise ProvenanceInputError("source SHA must be 40 or 64 lowercase hexadecimal characters")
    if SHA256_PATTERN.fullmatch(core_wheel_sha256) is None:
        raise ProvenanceInputError("Core wheel SHA-256 must be 64 lowercase hexadecimal characters")

    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": _subjects(artifacts),
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": (
                    "https://anulum.li/synapse-channel-fleet/github-actions-private-build/v1"
                ),
                "externalParameters": {
                    "source": {
                        "repository": repository,
                        "ref": source_ref,
                        "sha": source_sha,
                    }
                },
                "internalParameters": {
                    "workflowRef": workflow_ref,
                    "runnerOS": runner_os,
                    "pythonVersion": python_version,
                },
                "resolvedDependencies": [
                    {
                        "uri": f"pkg:pypi/synapse-channel@{core_version}",
                        "digest": {"sha256": core_wheel_sha256},
                    }
                ],
            },
            "runDetails": {
                "builder": {"id": "https://github.com/actions/runner"},
            },
        },
    }


def write_statement(path: Path, statement: dict[str, object]) -> None:
    """Create one owner-only statement file without replacing an existing path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(path, flags, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(statement, handle, allow_nan=False, indent=2, sort_keys=True)
            handle.write("\n")
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--source-ref", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--workflow-ref", required=True)
    parser.add_argument("--runner-os", required=True)
    parser.add_argument("--python-version", required=True)
    parser.add_argument("--core-version", required=True)
    parser.add_argument("--core-wheel-sha256", required=True)
    parser.add_argument("--artifact", action="append", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Write a validated unsigned provenance input and return a shell status."""
    arguments = _parser().parse_args(argv)
    try:
        statement = build_statement(
            repository=arguments.repository,
            source_ref=arguments.source_ref,
            source_sha=arguments.source_sha,
            workflow_ref=arguments.workflow_ref,
            runner_os=arguments.runner_os,
            python_version=arguments.python_version,
            core_version=arguments.core_version,
            core_wheel_sha256=arguments.core_wheel_sha256,
            artifacts=arguments.artifact,
        )
        write_statement(arguments.output, statement)
    except (OSError, ProvenanceInputError) as exc:
        _parser().error(str(exc))
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised by CI as a script
    raise SystemExit(main())
