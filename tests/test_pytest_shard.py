# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real indexed pytest execution regressions
"""Drive real pytest collection, execution, failures and lifecycle refusals."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from hang_guard import HANG_GUARD_SECONDS

ROOT = Path(__file__).parents[1]
SOURCE = "a" * 40


def _project(directory: Path, source: str = "def test_actual():\n    assert True\n") -> Path:
    directory.mkdir()
    (directory / "pytest.ini").write_text("[pytest]\n")
    (directory / "test_actual.py").write_text(source)
    (directory / "timings.json").write_text('{"format":1,"interpreters":{}}')
    return directory


def _run(
    directory: Path, options: list[str], *, sha: str = SOURCE
) -> subprocess.CompletedProcess[str]:
    environment = dict(
        os.environ,
        PYTHONPATH=str(ROOT),
        GITHUB_SHA=sha,
        GITHUB_RUN_ID="actual-run",
        GITHUB_RUN_ATTEMPT="2",
    )
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "tools.pytest_shard", "-q", *options],
        cwd=directory,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )


def _options(index: int = 0, count: int = 1) -> list[str]:
    return [
        f"--ci-shard-index={index}",
        f"--ci-shard-count={count}",
        "--ci-shard-output=receipt.json",
        "--ci-shard-plan=plan.json",
    ]


def _planning(count: int = 1) -> list[str]:
    return [
        "--collect-only",
        f"--ci-shard-count={count}",
        "--ci-shard-plan=plan.json",
        "--ci-shard-timings=timings.json",
    ]


def _plan(directory: Path, count: int = 1) -> None:
    (directory / "plan.json").unlink(missing_ok=True)
    result = _run(directory, _planning(count))
    assert result.returncode == 0, result.stdout + result.stderr


def test_default_pytest_is_unchanged_and_complete_shard_is_truthful(tmp_path: Path) -> None:
    """Inactive options leave vanilla pytest alone; active options retain actual phases."""
    directory = _project(tmp_path / "project")
    assert _run(directory, [], sha="").returncode == 0
    assert not (directory / "receipt.json").exists()
    _plan(directory)
    result = _run(directory, _options())
    assert result.returncode == 0, result.stdout + result.stderr
    receipt = json.loads((directory / "receipt.json").read_text())
    assert receipt["success"] is True and receipt["status"] == 0
    assert receipt["source"] == SOURCE and receipt["run"] == "actual-run"
    assert receipt["attempt"] == "2" and receipt["platform"] == sys.platform
    assert receipt["python"] == f"{sys.version_info.major}.{sys.version_info.minor}"
    assert receipt["selected"] == receipt["completed"] == receipt["called"]
    assert receipt["inventory"] == ["test_actual.py::test_actual"]
    assert receipt["skipped"] == []
    (directory / "pytest.ini").unlink()
    _plan(directory)
    assert _run(directory, _options()).returncode == 0
    assert (
        json.loads((directory / "receipt.json").read_text())["configuration"]
        != receipt["configuration"]
    )


def test_all_current_modules_execute_once_with_cold_and_warm_history(tmp_path: Path) -> None:
    """Each worker collects everything but retains a disjoint whole module selection."""
    directory = _project(tmp_path / "project")
    (directory / "test_second.py").write_text("def test_second():\n    assert True\n")
    (directory / "test_new.py").write_text("def test_new():\n    assert True\n")
    for history in (
        {},
        {
            f"{sys.version_info.major}.{sys.version_info.minor}": {
                "test_actual.py": 20,
                "test_removed.py": 500,
            }
        },
    ):
        (directory / "timings.json").write_text(json.dumps({"format": 1, "interpreters": history}))
        _plan(directory, 2)
        receipts = []
        for index in (0, 1):
            result = _run(directory, _options(index, 2))
            assert result.returncode == 0, result.stdout + result.stderr
            receipts.append(json.loads((directory / "receipt.json").read_text()))
        assert receipts[0]["inventory"] == receipts[1]["inventory"]
        selected = [node for receipt in receipts for node in receipt["selected"]]
        assert sorted(selected) == receipts[0]["inventory"]
        assert len(set(selected)) == 3


@pytest.mark.parametrize("missing", range(4))
def test_partial_options_refuse_before_execution(tmp_path: Path, missing: int) -> None:
    """Every coordinate and immutable input is required to activate sharding."""
    directory = _project(tmp_path / "project")
    options = _options()
    del options[missing]
    result = _run(directory, options)
    assert result.returncode == 4 and "require all options" in result.stderr
    assert not (directory / "receipt.json").exists()


@pytest.mark.parametrize(
    ("index", "count", "sha"),
    [(0, 0, SOURCE), (0, 129, SOURCE), (-1, 1, SOURCE), (1, 1, SOURCE), (0, 1, ""), (0, 1, "head")],
)
def test_invalid_execution_identity_is_refused(
    tmp_path: Path,
    index: int,
    count: int,
    sha: str,
) -> None:
    """Invalid coordinates and symbolic source revisions cannot identify artifacts."""
    directory = _project(tmp_path / "project")
    result = _run(directory, _options(index, count), sha=sha)
    assert result.returncode == 4 and "complete shards require all options" in result.stderr


@pytest.mark.parametrize("content", ["{", "missing"])
def test_unusable_shared_snapshot_is_refused(tmp_path: Path, content: str) -> None:
    """Discovery fails before a worker can receive a plan from invalid history."""
    directory = _project(tmp_path / "project")
    path = directory / "timings.json"
    if content == "missing":
        path.unlink()
    else:
        path.write_text(content)
    result = _run(directory, _planning())
    assert result.returncode == 4 and "shared timing input" in result.stderr


@pytest.mark.parametrize("case", ["missing", "matrix", "identity"])
def test_worker_refuses_a_missing_or_foreign_plan(tmp_path: Path, case: str) -> None:
    """Plan content must bind the worker before actual test execution begins."""
    directory = _project(tmp_path / "project")
    if case != "missing":
        _plan(directory)
    options = _options(count=2 if case == "matrix" else 1)
    result = _run(directory, options, sha="b" * 40 if case == "identity" else SOURCE)
    assert result.returncode == 4 and "invalid shared shard plan" in result.stderr
    assert not (directory / "receipt.json").exists()


def test_native_replay_requires_one_worker_and_unique_cases(tmp_path: Path) -> None:
    """A native batch permits platform variants with a single complete worker."""
    directory = _project(tmp_path / "project")
    _plan(directory)
    native = "--ci-shard-native-batch"
    result = _run(directory, [native])
    assert result.returncode == 4 and "complete shards require" in result.stderr
    result = _run(directory, [*_options(count=2), native])
    assert result.returncode == 4 and "valid worker coordinates" in result.stderr
    result = _run(
        directory,
        [
            *_options(),
            native,
            "--keep-duplicates",
            "test_actual.py",
            "test_actual.py",
        ],
    )
    assert result.returncode != 0 and "collection differs" in result.stderr


def test_empty_or_replacement_discovery_produces_no_new_plan(tmp_path: Path) -> None:
    """An empty collection or duplicate publication refuses a purported shared plan."""
    directory = _project(tmp_path / "project")
    _plan(directory)
    original = (directory / "plan.json").read_bytes()
    result = _run(directory, _planning())
    assert result.returncode != 0
    assert (directory / "plan.json").read_bytes() == original
    (directory / "plan.json").unlink()
    (directory / "test_actual.py").unlink()
    assert _run(directory, _planning()).returncode == 5
    assert not (directory / "plan.json").exists()


@pytest.mark.parametrize(
    "case",
    ["assertion", "setup", "teardown", "early-exit", "collect-only", "duplicate", "drift"],
)
def test_failed_or_unexecuted_collection_never_mints_success(tmp_path: Path, case: str) -> None:
    """Actual pytest failures, aborted runs and collection-only runs remain unsuccessful."""
    sources = {
        "assertion": "def test_actual():\n    assert False\n",
        "setup": (
            "import pytest\n@pytest.fixture(autouse=True)\ndef failure():\n"
            "    raise RuntimeError('setup')\ndef test_actual():\n    assert True\n"
        ),
        "teardown": (
            "import pytest\n@pytest.fixture(autouse=True)\ndef failure():\n    yield\n"
            "    raise RuntimeError('teardown')\ndef test_actual():\n    assert True\n"
        ),
        "early-exit": (
            "import pytest\ndef test_actual():\n    pytest.exit('aborted', returncode=0)\n"
        ),
    }
    directory = _project(
        tmp_path / "project", sources.get(case, "def test_actual():\n    assert True\n")
    )
    _plan(directory)
    options = _options()
    if case == "collect-only":
        options.append("--collect-only")
    elif case == "duplicate":
        options.extend(["--keep-duplicates", "test_actual.py", "test_actual.py"])
    elif case == "drift":
        (directory / "test_added.py").write_text("def test_added():\n    assert True\n")
    result = _run(directory, options)
    assert result.returncode != 0, result.stdout + result.stderr
    receipt = json.loads((directory / "receipt.json").read_text())
    assert receipt["success"] is False and receipt["status"] != 0


def test_actual_platform_skip_keeps_its_original_meaning(tmp_path: Path) -> None:
    """An actual pytest skip remains visible without pretending its body executed."""
    directory = _project(
        tmp_path / "project",
        "import pytest\n@pytest.mark.skip(reason='unsupported platform')\n"
        "def test_actual():\n    raise AssertionError('must not run')\n",
    )
    _plan(directory)
    result = _run(directory, _options())
    assert result.returncode == 0, result.stdout + result.stderr
    receipt = json.loads((directory / "receipt.json").read_text())
    assert receipt["success"] is True and receipt["called"] == []
    assert receipt["skipped"] == receipt["completed"] == receipt["selected"]
