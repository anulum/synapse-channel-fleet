# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real complete package artifact regressions
"""Qualify real pytest branch artifacts and refuse incomplete or foreign unions."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tomllib
from contextlib import chdir
from pathlib import Path
from typing import cast

import pytest
from tools.ci_coverage_ledger import write_ledger
from tools.ci_shard_artifacts import _counterpart, pack, verify

from hang_guard import HANG_GUARD_SECONDS

ROOT = Path(__file__).parents[1]
SOURCE = "a" * 40
VERSION = f"{sys.version_info.major}.{sys.version_info.minor}"


def _execute(
    root: Path,
    *,
    complete: bool,
    package: str | None = None,
    source: list[str] | None = None,
    extra: str | None = None,
    module_name: str = "app",
) -> Path:
    """Run two real shards with complementary or positive-only classification inputs."""
    project = root / "project"
    project.mkdir()
    module = project
    importer = module_name
    if package is not None:
        module = project / package
        module.mkdir()
        (module / "__init__.py").write_text("")
        importer = f"{package}.{module_name}"
    if extra is not None:
        (project / extra).mkdir()
        (project / extra / "__init__.py").write_text("")
    (module / f"{module_name}.py").write_text(
        "def classify(value):\n    if value > 0:\n        return 'positive'\n    return 'other'\n"
    )
    if source is None:
        source = [package] if package is not None else [str(project)]
    config = (
        '[tool.pytest.ini_options]\naddopts = "-q"\n'
        "[tool.coverage.run]\nbranch = true\nsource = "
        + json.dumps(source)
        + "\n[tool.coverage.report]\nfail_under = 93\nprecision = 2\n"
    )
    (project / "pyproject.toml").write_text(config)
    (project / "timings.json").write_text('{"format":1,"interpreters":{}}')
    (project / "test_positive.py").write_text(
        f"from {importer} import classify\n"
        "def test_positive():\n    assert classify(1) == 'positive'\n"
    )
    comparison = "classify(0) == 'other'" if complete else "classify(1) == 'positive'"
    (project / "test_other.py").write_text(
        f"from {importer} import classify\ndef test_other():\n    assert " + comparison + "\n"
    )
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("COVERAGE_", "COV_CORE_"))
    }
    environment.update(
        PYTHONPATH=str(ROOT),
        GITHUB_SHA=SOURCE,
        GITHUB_RUN_ID="actual-run",
        GITHUB_RUN_ATTEMPT="2",
    )
    discovery = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            "tools.pytest_shard",
            "--collect-only",
            "--ci-shard-count=2",
            "--ci-shard-plan=plan.json",
            "--ci-shard-timings=timings.json",
        ],
        cwd=project,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert discovery.returncode == 0, discovery.stdout + discovery.stderr
    for index in (0, 1):
        worker = root / f"worker-{index}"
        worker.mkdir()
        environment["COVERAGE_FILE"] = str(worker / "coverage.data")
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-p",
                "tools.pytest_shard",
                "--cov",
                "--cov-branch",
                "--cov-fail-under=0",
                f"--ci-shard-index={index}",
                "--ci-shard-count=2",
                f"--ci-shard-output={worker / 'receipt.json'}",
                "--ci-shard-plan=plan.json",
                "--junitxml",
                str(worker / "junit.xml"),
                "-o",
                "junit_family=xunit1",
            ],
            cwd=project,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
            timeout=HANG_GUARD_SECONDS,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        pack(
            worker / "receipt.json",
            worker / "coverage.data",
            project / "plan.json",
            worker / "junit.xml",
            root / "artifacts" / f"shard-{index}",
        )
    return root


@pytest.fixture(scope="module")
def executed(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Retain real complementary workers once for actual artifact consumer cases."""
    return _execute(tmp_path_factory.mktemp("fleet-package-artifacts"), complete=True)


def _copy(executed: Path, tmp_path: Path) -> Path:
    return Path(shutil.copytree(executed, tmp_path / "case"))


def _read(path: Path) -> dict[str, object]:
    record = json.loads(path.read_text())
    assert isinstance(record, dict)
    return cast("dict[str, object]", record)


def _verify(root: Path, output: str = "qualified", *, floor: float = 93, count: int = 2) -> None:
    verify(
        root / "artifacts",
        SOURCE,
        "actual-run",
        "2",
        VERSION,
        count,
        root / "project/pyproject.toml",
        root / "project/plan.json",
        root / output,
        floor,
    )


def test_actual_complete_union_satisfies_original_and_exact_gates(
    executed: Path,
    tmp_path: Path,
) -> None:
    """Combine actual branch data only after proving complete disjoint execution."""
    root = _copy(executed, tmp_path)
    _verify(root)
    coverage = _read(root / "qualified/coverage.json")
    ledger = _read(root / "qualified/coverage-ledger.json")
    assert ledger["totals"] == coverage["totals"]
    assert str(tmp_path) not in json.dumps(ledger)
    assert isinstance(ledger["identity"], dict)
    assert ledger["identity"]["source"] == SOURCE
    assert ledger["identity"]["python"] == VERSION
    totals = coverage["totals"]
    assert isinstance(totals, dict) and totals["percent_covered"] == 100
    history = _read(root / "qualified/timings.json")
    profiles = history["interpreters"]
    assert isinstance(profiles, dict) and set(profiles[VERSION]) == {
        "test_positive.py",
        "test_other.py",
    }
    _verify(root, "exact", floor=100)
    with pytest.raises(FileExistsError):
        _verify(root)


def test_real_undercovered_execution_never_publishes_qualified_history(
    tmp_path: Path,
) -> None:
    """Complete execution without the required app branches still fails coverage."""
    installed = tmp_path / "project/synapse_fleet"
    root = _execute(
        tmp_path,
        complete=False,
        package="synapse_fleet",
        source=[str(installed)],
        module_name="journal_storage",
    )
    shutil.copytree(installed, root / "project/src/synapse_fleet")
    policy = tomllib.loads((ROOT / "pyproject.toml").read_text())
    minimum = policy["tool"]["coverage"]["report"]["fail_under"]
    with pytest.raises(ValueError, match="below") as refused:
        verify(
            root / "artifacts",
            SOURCE,
            "actual-run",
            "2",
            VERSION,
            2,
            root / "project/pyproject.toml",
            root / "project/plan.json",
            root / "default",
        )
    assert str(refused.value).endswith(f"below {minimum:g}%")
    assert not (root / "default/coverage-ledger.json").exists()
    # This legacy module may have gaps. Only the aggregate floor can reject it.
    _verify(root, "meets", floor=66.66)
    totals = _read(root / "meets/coverage-ledger.json")["totals"]
    assert isinstance(totals, dict) and totals["percent_covered_display"] == "66.67"
    assert (root / "meets/timings.json").is_file()
    with pytest.raises(ValueError, match=r"4/6 is below 66\.67%"):
        _verify(root, "rounded", floor=66.67)
    assert not (root / "rounded/coverage-ledger.json").exists()
    assert not (root / "rounded/timings.json").exists()
    for floor in (93, 100):
        with pytest.raises(ValueError, match="below"):
            _verify(root, f"below-{floor}", floor=floor)
        assert not (root / f"below-{floor}/timings.json").exists()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("format", True),
        ("format", 1),
        ("success", False),
        ("status", 1),
        ("status", False),
        ("index", True),
        ("index", 2),
        ("count", 0),
        ("count", 129),
        ("inventory", None),
        ("inventory", [""]),
        ("inventory", ["z", "a"]),
        ("inventory", ["a", "a"]),
        ("inventory", [1]),
        ("selected", []),
        ("selected", ["test_foreign.py::test_foreign"]),
        ("completed", []),
        ("called", []),
        ("called", ["test_foreign.py::test_foreign"]),
        ("plan", "b" * 64),
        ("python", None),
        ("python", "0.0"),
        ("platform", "foreign"),
    ],
)
def test_incomplete_execution_receipts_cannot_be_packed(
    executed: Path,
    tmp_path: Path,
    field: str,
    value: object,
) -> None:
    """Refuse altered execution identity, inventory, completion and timing observations."""
    root = _copy(executed, tmp_path)
    manifest = root / "worker-0/receipt.json"
    record = _read(manifest)
    record[field] = value
    manifest.write_text(json.dumps(record))
    with pytest.raises(ValueError):
        pack(
            manifest,
            root / "worker-0/coverage.data",
            root / "project/plan.json",
            root / "worker-0/junit.xml",
            root / "new-artifact",
        )
    assert not (root / "new-artifact").exists()


@pytest.mark.parametrize("case", ["missing", "symlink", "oversize", "array", "corrupt-json"])
def test_unreadable_receipt_files_are_refused(executed: Path, tmp_path: Path, case: str) -> None:
    """Missing, redirected, unbounded or non-object JSON does not describe an execution."""
    root = _copy(executed, tmp_path)
    manifest = root / "worker-0/receipt.json"
    if case in {"missing", "symlink"}:
        manifest.unlink()
        if case == "symlink":
            manifest.symlink_to(root / "worker-1/receipt.json")
    else:
        manifest.write_text(
            {"oversize": " " * (16 * 1024 * 1024 + 1), "array": "[]", "corrupt-json": "{"}[case]
        )
    with pytest.raises(ValueError):
        pack(
            manifest,
            root / "worker-0/coverage.data",
            root / "project/plan.json",
            root / "worker-0/junit.xml",
            root / "new-artifact",
        )


@pytest.mark.parametrize("case", ["missing", "empty", "symlink", "line-only"])
def test_actual_branch_data_is_mandatory(executed: Path, tmp_path: Path, case: str) -> None:
    """A completed receipt cannot replace missing or actual non-branch coverage observations."""
    root = _copy(executed, tmp_path)
    data = root / "worker-0/coverage.data"
    data.unlink()
    if case == "empty":
        data.touch()
    elif case == "symlink":
        data.symlink_to(root / "worker-1/coverage.data")
    elif case == "line-only":
        config = root / "line.ini"
        config.write_text("[run]\nbranch = false\n")
        environment = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("COVERAGE_", "COV_CORE_"))
        }
        environment["COVERAGE_FILE"] = str(data)
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "coverage",
                "run",
                "--rcfile",
                str(config),
                str(root / "project/app.py"),
            ],
            env=environment,
            capture_output=True,
            text=True,
            check=False,
            timeout=HANG_GUARD_SECONDS,
        )
        assert result.returncode == 0, result.stderr
    with pytest.raises(ValueError):
        pack(
            root / "worker-0/receipt.json",
            data,
            root / "project/plan.json",
            root / "worker-0/junit.xml",
            root / "new-artifact",
        )


@pytest.mark.parametrize(
    "case",
    [
        "missing-shard",
        "extra-shard",
        "duplicate-index",
        "foreign-source",
        "foreign-run",
        "foreign-attempt",
        "foreign-python",
        "foreign-platform",
        "foreign-config",
        "wrong-population",
        "different-inventory",
        "missing-selection",
        "swapped-selections",
        "failed-execution",
        "altered-data",
        "altered-junit",
        "invalid-junit-digest",
        "invalid-digest",
        "missing-digest",
        "wrong-profile",
        "wrong-format",
        "missing-sources",
        "invalid-sources",
        "foreign-sources",
        "extra-field",
        "execution-shape",
        "changed-plan",
        "foreign-plan",
    ],
)
def test_incomplete_or_foreign_artifact_union_is_refused(
    executed: Path,
    tmp_path: Path,
    case: str,
) -> None:
    """Refuse missing workers and artifacts from a different execution profile."""
    root = _copy(executed, tmp_path)
    metadata = root / "artifacts/shard-1/artifact.json"
    record = _read(metadata)
    execution = record["execution"]
    assert isinstance(execution, dict)
    if case == "missing-shard":
        metadata.unlink()
    elif case == "extra-shard":
        shutil.copytree(root / "artifacts/shard-1", root / "artifacts/extra")
    elif case == "altered-data":
        with (metadata.parent / "coverage.data").open("ab") as stream:
            stream.write(b"changed")
    elif case == "altered-junit":
        xml = metadata.parent / "junit.xml"
        xml.write_bytes(xml.read_bytes() + b"\n")
    elif case == "changed-plan":
        plan = root / "project/plan.json"
        plan.write_text(plan.read_text() + "\n")
    elif case == "foreign-plan":
        plan = root / "project/plan.json"
        foreign = json.loads(plan.read_text())
        foreign["identity"]["run"] = "foreign"
        plan.write_text(json.dumps(foreign))
    else:
        fields = {
            "foreign-source": "source",
            "foreign-run": "run",
            "foreign-attempt": "attempt",
            "foreign-python": "python",
            "foreign-platform": "platform",
            "foreign-config": "configuration",
        }
        if case in fields:
            execution[fields[case]] = "foreign"
        elif case == "duplicate-index":
            execution["index"] = 0
        elif case == "wrong-population":
            execution["count"] = 3
        elif case == "different-inventory":
            execution["inventory"] = sorted([*execution["inventory"], "test_extra.py::test_extra"])
        elif case == "missing-selection":
            execution["selected"] = []
        elif case == "swapped-selections":
            first = root / "artifacts/shard-0/artifact.json"
            other = _read(first)
            other_execution = other["execution"]
            assert isinstance(other_execution, dict)
            execution["selected"], other_execution["selected"] = (
                other_execution["selected"],
                execution["selected"],
            )
            first.write_text(json.dumps(other))
        elif case == "failed-execution":
            execution["success"] = False
        elif case == "invalid-digest":
            record["coverage"] = "invalid"
        elif case == "invalid-junit-digest":
            record["junit"] = "invalid"
        elif case == "missing-digest":
            record["coverage"] = None
        elif case == "wrong-profile":
            record["profile"] = "other"
        elif case == "wrong-format":
            record["format"] = 1
        elif case == "missing-sources":
            del record["sources"]
        elif case == "invalid-sources":
            record["sources"] = {"app.py": "invalid"}
        elif case == "foreign-sources":
            record["sources"] = {str(root / "project/other.py"): "0" * 64}
        elif case == "extra-field":
            record["unexpected"] = True
        else:
            record["execution"] = []
        metadata.write_text(json.dumps(record))
    with pytest.raises(ValueError):
        _verify(root)
    assert not (root / "qualified/timings.json").exists()


@pytest.mark.parametrize("field", ["platform", "python"])
def test_worker_cannot_pack_another_platforms_qualified_plan(
    executed: Path, tmp_path: Path, field: str
) -> None:
    """A self-consistent foreign plan and receipt still cannot seal local coverage."""
    root = _copy(executed, tmp_path)
    plan = root / "project/plan.json"
    manifest = root / "worker-0/receipt.json"
    foreign = json.loads(plan.read_text())
    value = "win32" if field == "platform" else "0.0"
    foreign["identity"][field] = value
    plan.write_text(json.dumps(foreign))
    receipt = _read(manifest)
    receipt[field] = value
    receipt["plan"] = hashlib.sha256(plan.read_bytes()).hexdigest()
    manifest.write_text(json.dumps(receipt))
    with pytest.raises(ValueError, match="runner"):
        pack(
            manifest,
            root / "worker-0/coverage.data",
            plan,
            root / "worker-0/junit.xml",
            root / "new-artifact",
        )


@pytest.mark.parametrize(
    ("count", "floor"), [(0, 93), (129, 93), (True, 93), (2, -1), (2, 101), (2, float("nan"))]
)
def test_invalid_aggregate_profile_is_refused(
    executed: Path,
    tmp_path: Path,
    count: int,
    floor: float,
) -> None:
    """An invalid population or threshold cannot redefine the required aggregate."""
    root = _copy(executed, tmp_path)
    with pytest.raises(ValueError, match="expected coverage profile"):
        _verify(root, count=count, floor=floor)


def test_workflow_script_pack_verify_and_refusal(executed: Path, tmp_path: Path) -> None:
    """Run both real script subcommands with actual accumulated branch data."""
    root = _copy(executed, tmp_path)
    command = [sys.executable, str(ROOT / "tools/ci_shard_artifacts.py")]
    package = subprocess.run(
        [
            *command,
            "pack",
            "--manifest",
            str(root / "worker-0/receipt.json"),
            "--data",
            str(root / "worker-0/coverage.data"),
            "--plan",
            str(root / "project/plan.json"),
            "--junit",
            str(root / "worker-0/junit.xml"),
            "--output",
            str(root / "script-artifact"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert package.returncode == 0, package.stderr
    verify_command = [
        *command,
        "verify",
        "--root",
        str(root / "artifacts"),
        "--source",
        SOURCE,
        "--run",
        "actual-run",
        "--attempt",
        "2",
        "--python",
        VERSION,
        "--count",
        "2",
        "--config",
        str(root / "project/pyproject.toml"),
        "--plan",
        str(root / "project/plan.json"),
        "--output",
        str(root / "script-union"),
    ]
    result = subprocess.run(verify_command, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (root / "script-union/timings.json").is_file()
    refused = subprocess.run(verify_command, capture_output=True, text=True, check=False)
    assert refused.returncode == 1 and "refused" in refused.stderr


@pytest.mark.parametrize("artifact", [False, True])
def test_duplicate_receipt_and_artifact_fields_are_refused(
    executed: Path,
    tmp_path: Path,
    artifact: bool,
) -> None:
    """Ambiguous JSON fields cannot redefine a completed execution or its data digest."""
    root = _copy(executed, tmp_path)
    if artifact:
        path = root / "artifacts/shard-0/artifact.json"
        content = path.read_text().rstrip()
        path.write_text(content[:-1] + ',"format":1}')
        with pytest.raises(ValueError, match="duplicate"):
            _verify(root)
    else:
        path = root / "worker-0/receipt.json"
        content = path.read_text().rstrip()
        path.write_text(content[:-1] + ',"status":0}')
        with pytest.raises(ValueError, match="duplicate"):
            pack(
                path,
                root / "worker-0/coverage.data",
                root / "project/plan.json",
                root / "worker-0/junit.xml",
                root / "new-artifact",
            )


def _relocated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Execute real package workers, then move the project as another interpreter prefix would.

    The configuration names the package, not a path, so its bound digest is unchanged by
    the move, exactly as an installed package moves between patch-release prefixes.
    """
    measured = tmp_path / "measured"
    measured.mkdir()
    root = _execute(
        measured,
        complete=True,
        package="fleetprobe",
        source=["fleetaux", "fleetprobe"],
        extra="fleetaux",
    )
    moved = tmp_path / "aggregate/project"
    moved.parent.mkdir()
    shutil.move(root / "project", moved)
    monkeypatch.syspath_prepend(str(moved))
    return root


def _verify_relocated(root: Path, output: str = "qualified") -> None:
    moved = root.parent / "aggregate/project"
    verify(
        root / "artifacts",
        SOURCE,
        "actual-run",
        "2",
        VERSION,
        2,
        moved / "pyproject.toml",
        moved / "plan.json",
        root / output,
        100,
    )


def test_identical_sources_under_another_prefix_are_combined(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A worker root on another prefix maps onto byte-identical local package sources."""
    root = _relocated(tmp_path, monkeypatch)
    _verify_relocated(root)
    coverage = _read(root / "qualified/coverage.json")
    ledger = _read(root / "qualified/coverage-ledger.json")
    assert isinstance(ledger["files"], dict)
    assert set(ledger["files"]) == {
        "fleetaux/__init__.py",
        "fleetprobe/__init__.py",
        "fleetprobe/app.py",
    }
    assert str(tmp_path) not in json.dumps(ledger)
    totals = coverage["totals"]
    assert isinstance(totals, dict) and totals["percent_covered"] == 100
    files = coverage["files"]
    assert isinstance(files, dict)
    local = root.parent / "aggregate/project"
    assert str(local / "fleetprobe/app.py") in files
    assert all(name.startswith(str(local) + "/") for name in files)


@pytest.mark.parametrize("case", ["changed", "missing"])
def test_relocated_sources_must_be_present_and_identical(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """A worker root is never remapped onto different or absent local bytes."""
    root = _relocated(tmp_path, monkeypatch)
    source = root.parent / "aggregate/project/fleetprobe/app.py"
    if case == "changed":
        source.write_text(source.read_text() + "# changed\n")
        match = "differs from the local file"
    else:
        source.unlink()
        match = "no local counterpart"
    with pytest.raises(ValueError, match=match):
        _verify_relocated(root)
    assert not (root / "qualified/timings.json").exists()


@pytest.mark.parametrize(
    ("package", "source", "match"),
    [
        (None, [], "names no source"),
        ("fleetprobe_elsewhere", None, "not one importable package"),
    ],
)
def test_a_coverage_source_the_aggregate_cannot_resolve_is_refused(
    tmp_path: Path, package: str | None, source: list[str] | None, match: str
) -> None:
    """Without a resolvable local source root the aggregate never reports the union."""
    root = _execute(tmp_path, complete=True, package=package, source=source)
    with pytest.raises(ValueError, match=match):
        _verify(root)
    assert not (root / "qualified/timings.json").exists()


def test_a_measured_source_missing_on_the_worker_cannot_be_packed(tmp_path: Path) -> None:
    """A worker cannot seal data whose measured source bytes it can no longer prove."""
    root = _execute(tmp_path, complete=True)
    (root / "project/app.py").unlink()
    with pytest.raises(ValueError, match="not an ordinary file"):
        pack(
            root / "worker-0/receipt.json",
            root / "worker-0/coverage.data",
            root / "project/plan.json",
            root / "worker-0/junit.xml",
            root / "new-artifact",
        )


def test_a_measured_path_naming_its_root_twice_is_refused(tmp_path: Path) -> None:
    """A nested directory of the root's name cannot pick an ambiguous worker root."""
    root = tmp_path / "fleetprobe"
    (root / "fleetprobe").mkdir(parents=True)
    (root / "fleetprobe/app.py").write_text("")
    with pytest.raises(ValueError, match="more than once"):
        _counterpart("/worker/fleetprobe/fleetprobe/app.py", [root])


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        ("new", "100%"),
        ("line", "100%"),
        ("statements", "branch data"),
        ("missing", "every installed module"),
        ("checkout", "differ from checkout"),
        ("unknown", "unknown or duplicate"),
        ("excluded", "new coverage exclusions"),
        ("pragma-cover", "manual coverage suppression"),
        ("pragma-branch", "manual coverage suppression"),
        ("empty", "no measurable"),
        ("legacy", ""),
    ],
)
def test_real_branch_only_debt_and_package_inventory(
    tmp_path: Path, case: str, reason: str
) -> None:
    """Measure a real missing return path with every statement executed and verify custody."""
    installed = tmp_path / "installed/synapse_fleet"
    installed.mkdir(parents=True)
    name = "fresh.py" if case in {"new", "line"} else "journal_storage.py"
    if case.startswith("pragma-"):
        name = "maintenance_process_windows.py"
    module = installed / name
    code = "def choose(ok):\n    if ok:\n        return True\n\nassert choose(True)\n"
    if case == "empty":
        code = ""
    if case == "line":
        code = "def never_called():\n    return 1\n"
    if case == "pragma-cover":
        code = code.replace("if ok:", "if ok:  # PRAGMA: NO COVER")
    if case == "pragma-branch":
        code = code.replace("if ok:", "if ok:  # pragma: no branch")
    if case == "excluded":
        code += "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import sys\n"
    module.write_text(code)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("COVERAGE_", "COV_CORE_"))}
    branch = [] if case == "statements" else ["--branch"]
    for args in (["run", *branch, str(module)], ["json"]):
        subprocess.run([sys.executable, "-m", "coverage", *args], cwd=tmp_path, env=env, check=True)
    measured = _read(tmp_path / "coverage.json")
    totals = measured["totals"]
    assert isinstance(totals, dict) and totals["missing_lines"] == int(case == "line")
    assert totals.get("missing_branches", 0) == int(
        case not in {"empty", "line", "statements", "pragma-cover", "pragma-branch"}
    )
    if case == "missing":
        (installed / "omitted.py").write_text("value = 1\n")
    if case == "unknown":
        module.rename(installed / "other.py")
    checkout = tmp_path / "src/synapse_fleet"
    shutil.copytree(installed, checkout)
    if case == "checkout":
        (checkout / name).write_text("value = 2\n")
    target = tmp_path / "coverage-ledger.json"
    if reason:
        with chdir(tmp_path), pytest.raises(ValueError, match=reason):
            write_ledger(tmp_path, [installed], tmp_path, {"source": SOURCE}, floor=50)
        assert not target.exists()
    else:
        with chdir(tmp_path):
            # A legacy module may have gaps, but it must still meet the aggregate floor.
            with pytest.raises(ValueError, match=r"5/6 is below 83\.34%"):
                write_ledger(tmp_path, [installed], tmp_path, {"source": SOURCE}, floor=83.34)
            assert not target.exists()
            write_ledger(tmp_path, [installed], tmp_path, {"source": SOURCE}, floor=83.33)
        files = _read(target)["files"]
        assert isinstance(files, dict) and set(files) == {"synapse_fleet/journal_storage.py"}
        row = files["synapse_fleet/journal_storage.py"]
        assert row["executed_lines"] == [1, 2, 3, 5]
        assert row["executed_branches"] == [[2, 3]]
        assert row["missing_lines"] == [] and row["missing_branches"] == [[2, -1]]
        assert row["sha256"] == hashlib.sha256(module.read_bytes()).hexdigest()
