# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — complete module scheduling regressions
"""Exercise whole module partitions and shared history through public APIs and CLI."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from tools.ci_shard_schedule import (
    load_snapshot,
    merge_snapshots,
    module_partitions,
    validate_durations,
)

ROOT = Path(__file__).parents[1]


def test_current_collection_is_complete_and_module_coherent() -> None:
    """Old history cannot hide new tests or restore removed tests."""
    ids = [
        "tests/test_a.py::test_1",
        "tests/test_a.py::test_2",
        "tests/test_b.py::test_1",
        "tests/test_new.py::test_1",
    ]
    cold = module_partitions(ids, 2, {})
    assert cold == ((ids[0], ids[1], ids[3]), (ids[2],))
    warm = module_partitions(
        ids[::-1], 2, {"tests/test_a.py": 0, "tests/test_b.py": 20, "tests/test_removed.py": 900}
    )
    assert warm == ((ids[2],), (ids[0], ids[1], ids[3]))
    assert sorted(node for part in warm for node in part) == sorted(ids)
    assert module_partitions([], 2, {}) == ((), ())
    assert module_partitions(ids, 1, {}) == (tuple(sorted(ids)),)


@pytest.mark.parametrize(
    "raw",
    [
        [],
        {1: 1},
        {"x.txt": 1},
        {"/test.py": 1},
        {"../test.py": 1},
        {"x\\test.py": 1},
        {"x\0.py": 1},
        {"test.py": True},
        {"test.py": "1"},
        {"test.py": -1},
        {"test.py": 86401},
        {"test.py": 10**400},
        {"test.py": float("inf")},
        {"test.py": float("nan")},
    ],
)
def test_invalid_history_weights_are_refused(raw: object) -> None:
    """Unsafe module paths and nonfinite or out-of-bound costs are not advice."""
    with pytest.raises(ValueError):
        validate_durations(raw)


@pytest.mark.parametrize("count", [True, 0, -1, 129])
def test_invalid_worker_populations_are_refused(count: int) -> None:
    """Do not schedule into boolean, empty or unbounded worker populations."""
    with pytest.raises(ValueError, match="population"):
        module_partitions(["tests/test_a.py::test_a"], count, {})


@pytest.mark.parametrize("ids", [[""], ["a", "a"]])
def test_invalid_actual_inventory_is_refused(ids: list[str]) -> None:
    """Empty or duplicate collected test identities cannot produce partitions."""
    with pytest.raises(ValueError, match="collection"):
        module_partitions(ids, 2, {})


def test_snapshot_bytes_and_each_interpreter_are_validated(tmp_path: Path) -> None:
    """Bind cold and populated histories to the exact shared input bytes."""
    path = tmp_path / "timings.json"
    content = '{"format":1,"interpreters":{"3.12":{"tests/test_a.py":86400}}}'
    path.write_text(content)
    assert load_snapshot(path) == (
        hashlib.sha256(content.encode()).hexdigest(),
        {"3.12": {"tests/test_a.py": 86400.0}},
    )
    path.write_text('{"format":1,"interpreters":{}}')
    assert load_snapshot(path)[1] == {}
    alias = tmp_path / "link.json"
    alias.symlink_to(path)
    with pytest.raises(ValueError, match="ordinary"):
        load_snapshot(alias)
    with pytest.raises(ValueError, match="ordinary"):
        load_snapshot(tmp_path / "absent.json")
    path.write_bytes(b" " * (16 * 1024 * 1024 + 1))
    with pytest.raises(ValueError, match="byte limit"):
        load_snapshot(path)


@pytest.mark.parametrize(
    "content",
    [
        "[]",
        "{",
        '{"format":1}',
        '{"format":true,"interpreters":{}}',
        '{"format":2,"interpreters":{}}',
        '{"format":1,"interpreters":[]}',
        '{"format":1,"interpreters":{},"extra":0}',
        '{"format":1,"interpreters":{"3.x":{}}}',
        '{"format":1,"format":1,"interpreters":{}}',
        '{"format":1,"interpreters":{"3.12":{"tests/test_a.py":1,"tests/test_a.py":2}}}',
        '{"format":1,"interpreters":{"3.12":[]}}',
    ],
)
def test_malformed_snapshots_are_refused(tmp_path: Path, content: str) -> None:
    """Reject ambiguous JSON and schema drift before any shard starts."""
    path = tmp_path / "timings.json"
    path.write_text(content)
    with pytest.raises(ValueError):
        load_snapshot(path)


def test_complete_profiles_merge_through_api_and_workflow_cli(tmp_path: Path) -> None:
    """Require exactly one successful observation per advertised interpreter."""
    for version in ("3.11", "3.12"):
        directory = tmp_path / version
        directory.mkdir()
        (directory / "timings.json").write_text(
            json.dumps({"format": 1, "interpreters": {version: {"tests/test_a.py": 2}}})
        )
    output = tmp_path / "api.json"
    merge_snapshots(tmp_path, ["3.11", "3.12"], output)
    assert set(load_snapshot(output)[1]) == {"3.11", "3.12"}
    with pytest.raises(FileExistsError):
        merge_snapshots(tmp_path, ["3.11", "3.12"], output)
    command = [
        sys.executable,
        "-m",
        "tools.ci_shard_schedule",
        "merge",
        "--root",
        str(tmp_path),
        "--python",
        "3.11",
        "3.12",
        "--output",
        str(tmp_path / "cli.json"),
    ]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    assert load_snapshot(tmp_path / "cli.json")[1] == load_snapshot(output)[1]
    failed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
    assert failed.returncode == 1 and "refused" in failed.stderr


@pytest.mark.parametrize(
    "case",
    [
        "empty",
        "duplicate-matrix",
        "missing",
        "foreign",
        "duplicate",
        "empty-profile",
        "multiple-profiles",
    ],
)
def test_incomplete_profile_merges_are_refused(tmp_path: Path, case: str) -> None:
    """Do not publish a partial, duplicate or foreign future timing snapshot."""
    versions = ["3.12"]
    if case == "empty":
        versions = []
    elif case == "duplicate-matrix":
        versions = ["3.12", "3.12"]
    else:
        profiles: dict[str, dict[str, float]] = {"3.12": {}}
        if case == "foreign":
            profiles = {"3.11": {}}
        elif case == "empty-profile":
            profiles = {}
        elif case == "multiple-profiles":
            profiles["3.13"] = {}
        if case != "missing":
            for name in ["first", "second"] if case == "duplicate" else ["first"]:
                directory = tmp_path / name
                directory.mkdir()
                (directory / "timings.json").write_text(
                    json.dumps({"format": 1, "interpreters": profiles})
                )
    with pytest.raises(ValueError):
        merge_snapshots(tmp_path, versions, tmp_path / "result.json")
