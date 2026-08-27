# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — provenance input tests
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import TypedDict, cast

import pytest

ROOT = Path(__file__).parents[1]


class _Digest(TypedDict):
    sha256: str


class _Subject(TypedDict):
    name: str
    digest: _Digest


class _ResolvedDependency(TypedDict):
    uri: str
    digest: _Digest


class _BuildDefinition(TypedDict):
    resolvedDependencies: list[_ResolvedDependency]


class _Predicate(TypedDict):
    buildDefinition: _BuildDefinition


class _Statement(TypedDict):
    subject: list[_Subject]
    predicate: _Predicate


def _load_tool(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


TOOL = _load_tool("build_provenance_input")
ProvenanceInputError = TOOL.ProvenanceInputError
build_statement = TOOL.build_statement
main = TOOL.main
write_statement = TOOL.write_statement

CORE_DIGEST = "d82c68b1e307d3f0f62fbe52022de9731fb5fff55f48cdd065359a2e7717df93"
SOURCE_SHA = "1b2226b85c693b89ac2063e867c2687dce0168c3"


def _statement(artifacts: list[Path]) -> _Statement:
    return cast(
        _Statement,
        build_statement(
            repository="https://github.com/anulum/synapse-channel-fleet",
            source_ref="refs/heads/main",
            source_sha=SOURCE_SHA,
            workflow_ref=(
                "anulum/synapse-channel-fleet/.github/workflows/supply-chain.yml@refs/heads/main"
            ),
            runner_os="Linux",
            python_version="3.12.3",
            core_version="0.99.21",
            core_wheel_sha256=CORE_DIGEST,
            artifacts=artifacts,
        ),
    )


def test_statement_is_sorted_and_binds_exact_artifacts(tmp_path: Path) -> None:
    wheel = tmp_path / "z.whl"
    sdist = tmp_path / "a.tar.gz"
    wheel.write_bytes(b"wheel")
    sdist.write_bytes(b"sdist")

    statement = _statement([wheel, sdist])
    subjects = statement["subject"]

    assert isinstance(subjects, list)
    assert [subject["name"] for subject in subjects] == ["a.tar.gz", "z.whl"]
    assert subjects[0]["digest"]["sha256"] == hashlib.sha256(b"sdist").hexdigest()
    predicate = statement["predicate"]
    assert predicate["buildDefinition"]["resolvedDependencies"] == [
        {
            "uri": "pkg:pypi/synapse-channel@0.99.21",
            "digest": {"sha256": CORE_DIGEST},
        }
    ]


def test_statement_refuses_symlinks_duplicate_names_and_bad_hashes(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact.whl"
    artifact.write_bytes(b"wheel")
    symlink = tmp_path / "link.whl"
    symlink.symlink_to(artifact)
    with pytest.raises(ProvenanceInputError, match="non-symlink"):
        _statement([symlink])

    other_dir = tmp_path / "other"
    other_dir.mkdir()
    duplicate = other_dir / artifact.name
    duplicate.write_bytes(b"other")
    with pytest.raises(ProvenanceInputError, match="basenames"):
        _statement([artifact, duplicate])

    with pytest.raises(ProvenanceInputError, match="Core wheel"):
        build_statement(
            repository="https://example.invalid/repo",
            source_ref="refs/heads/main",
            source_sha=SOURCE_SHA,
            workflow_ref="workflow",
            runner_os="Linux",
            python_version="3.12",
            core_version="0.99.21",
            core_wheel_sha256="bad",
            artifacts=[artifact],
        )


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("repository", "", "1..512"),
        ("source_ref", "refs/heads/main\nunsafe", "control"),
        ("source_sha", "A" * 40, "source SHA"),
        ("artifacts", [], "at least one"),
    ],
)
def test_statement_refuses_malformed_bounded_inputs(
    tmp_path: Path,
    field: str,
    value: object,
    message: str,
) -> None:
    artifact = tmp_path / "artifact.whl"
    artifact.write_bytes(b"wheel")
    arguments: dict[str, object] = {
        "repository": "https://github.com/anulum/synapse-channel-fleet",
        "source_ref": "refs/heads/main",
        "source_sha": SOURCE_SHA,
        "workflow_ref": "workflow",
        "runner_os": "Linux",
        "python_version": "3.12.3",
        "core_version": "0.99.21",
        "core_wheel_sha256": CORE_DIGEST,
        "artifacts": [artifact],
    }
    arguments[field] = value

    with pytest.raises(ProvenanceInputError, match=message):
        build_statement(**arguments)


def test_statement_refuses_oversized_artifact(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    artifact = tmp_path / "artifact.whl"
    artifact.write_bytes(b"wheel")
    monkeypatch.setattr(TOOL, "MAX_ARTIFACT_BYTES", 1)

    with pytest.raises(ProvenanceInputError, match="exceeds"):
        _statement([artifact])


def test_output_is_owner_only_new_only_and_valid_json(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact.whl"
    artifact.write_bytes(b"wheel")
    output = tmp_path / "evidence" / "provenance.json"

    write_statement(output, _statement([artifact]))

    assert output.stat().st_mode & 0o777 == 0o600
    assert json.loads(output.read_text(encoding="utf-8"))["_type"].endswith("Statement/v1")
    with pytest.raises(FileExistsError):
        write_statement(output, _statement([artifact]))


def test_output_cleanup_removes_partial_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    artifact = tmp_path / "artifact.whl"
    artifact.write_bytes(b"wheel")
    output = tmp_path / "provenance.json"

    def fail_dump(*args: object, **kwargs: object) -> None:
        raise TypeError("synthetic serialization failure")

    monkeypatch.setattr(TOOL.json, "dump", fail_dump)
    with pytest.raises(TypeError, match="synthetic"):
        write_statement(output, _statement([artifact]))
    assert not output.exists()


def test_cli_writes_the_statement(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact.whl"
    artifact.write_bytes(b"wheel")
    output = tmp_path / "provenance.json"

    assert (
        main(
            [
                "--repository",
                "https://github.com/anulum/synapse-channel-fleet",
                "--source-ref",
                "refs/heads/main",
                "--source-sha",
                SOURCE_SHA,
                "--workflow-ref",
                "workflow",
                "--runner-os",
                "Linux",
                "--python-version",
                "3.12.3",
                "--core-version",
                "0.99.21",
                "--core-wheel-sha256",
                CORE_DIGEST,
                "--artifact",
                str(artifact),
                "--output",
                str(output),
            ]
        )
        == 0
    )
    assert output.is_file()


def test_cli_reports_invalid_artifact(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(
            [
                "--repository",
                "https://github.com/anulum/synapse-channel-fleet",
                "--source-ref",
                "refs/heads/main",
                "--source-sha",
                SOURCE_SHA,
                "--workflow-ref",
                "workflow",
                "--runner-os",
                "Linux",
                "--python-version",
                "3.12.3",
                "--core-version",
                "0.99.21",
                "--core-wheel-sha256",
                CORE_DIGEST,
                "--artifact",
                str(tmp_path / "missing.whl"),
                "--output",
                str(tmp_path / "provenance.json"),
            ]
        )

    assert exc.value.code == 2
    assert "regular non-symlink" in capsys.readouterr().err
