# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — native custody planning and replay regressions
"""Verify exact native groups and replay them through actual pytest subprocesses."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from coverage import CoverageData
from tools.ci_shard_native import NATIVE_LANE, main, plan_native, prepare_native, verify_native
from tools.ci_shard_plan import run_identity, seal_plan

ROOT = Path(__file__).parents[1]
NODES = (
    "tests/test_alpha.py::test_a",
    "tests/test_alpha.py::test_b",
    "tests/test_beta.py::test_b",
)
SOURCE = "a" * 40


def _inputs(directory: Path, **fields: str) -> tuple[Path, Path, Path]:
    identity = {**run_identity(None), "source": SOURCE, "python": "3.15", "platform": "linux"}
    package = directory / "package.json"
    seal_plan(package, {**identity, **fields}, NODES, (NODES,))
    timings = directory / "timings.json"
    timings.write_text('{"format":1,"interpreters":{}}')
    return package, timings, directory / "native.json"


def test_native_planner_retains_sequence_and_explicit_nodes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Preserve native pytest process boundaries and deliberate partial-file selectors."""
    package, timings, native = _inputs(tmp_path)
    monkeypatch.setenv(
        "NATIVE_CUSTODY",
        "\ntests/test_beta.py\ntests/test_alpha.py::test_a tests/test_alpha.py::test_b\n",
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.ci_shard_native",
            "plan",
            "--package",
            str(package),
            "--timings",
            str(timings),
            "--output",
            str(native),
        ],
        cwd=ROOT,
        env=os.environ,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(native.read_text())
    assert data["identity"]["platform"] == "win32"
    assert data["batches"][0]["inventory"] == [NODES[2]]
    assert data["batches"][1]["inventory"] == list(NODES[:2])
    with pytest.raises(FileExistsError):
        plan_native(package, "tests/test_alpha.py", timings, native)


@pytest.mark.parametrize(
    ("selectors", "version", "platform", "message"),
    [
        ("tests/test_missing.py", "3.15", "linux", "unknown"),
        ("tests/test_alpha.py tests/test_alpha.py::test_b", "3.15", "linux", "duplicated"),
        ("tests/test_alpha.py::test_a\ntests/test_alpha.py::test_b", "3.15", "linux", "once"),
        ("   \n", "3.15", "linux", "once"),
        ("tests/test_alpha.py", "3.13", "linux", "Python 3.15"),
        ("tests/test_alpha.py", "3.15", "win32", "Python 3.15"),
    ],
)
def test_native_planner_refuses_missing_or_duplicate_module_ownership(
    tmp_path: Path, selectors: str, version: str, platform: str, message: str
) -> None:
    """Reject uncollected selectors, cross-session module splits and foreign discovery."""
    package, timings, native = _inputs(tmp_path, python=version, platform=platform)
    with pytest.raises(ValueError, match=message):
        plan_native(package, selectors, timings, native)


def _replay(directory: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, Path]:
    monkeypatch.chdir(directory)
    monkeypatch.setenv("GITHUB_SHA", SOURCE)
    monkeypatch.setenv("PYTHONPATH", str(ROOT))
    config = directory / "pyproject.toml"
    config.write_text(
        '[tool.coverage.run]\nsource = ["synapse_fleet"]\nbranch = true\npatch = ["subprocess"]\n'
    )
    tests = directory / "tests"
    tests.mkdir()
    (tests / "test_alpha.py").write_text(
        "from synapse_fleet.journal_codec import decode_journal\n"
        "import pytest\n@pytest.mark.parametrize('variant', ['one', 'two'])\n"
        "def test_a(variant):\n    assert decode_journal(variant, b'') == []\n"
    )
    (tests / "test_beta.py").write_text(
        "import subprocess, sys\n"
        "def test_b():\n"
        "    subprocess.run([sys.executable, '-c', "
        '"from synapse_fleet.journal_codec import encode_event_batch; '
        "assert encode_event_batch('peer', [], after_seq=3) == (b'', 3)\"], check=True)\n"
    )
    native = directory / "native.json"
    native.write_text(
        json.dumps(
            {
                "format": 1,
                "identity": run_identity(config),
                "batches": [
                    {"selectors": ["tests/test_alpha.py"], "inventory": [NODES[0]]},
                    {"selectors": ["tests/test_beta.py"], "inventory": [NODES[2]]},
                ],
            }
        )
    )
    return native, config, directory / "results"


def _execute_batch(file: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "coverage",
            "run",
            "--branch",
            "--parallel-mode",
            *file.read_text(encoding="utf-8").splitlines(),
        ],
        env={k: v for k, v in os.environ.items() if not k.startswith(("COV_CORE_", "COVERAGE_"))},
        capture_output=True,
        text=True,
        check=False,
    )


def _complete_batches(output: Path) -> None:
    for file in (output / "arguments.txt").read_text().splitlines():
        result = _execute_batch(Path(file))
        assert result.returncode == 0, result.stdout + result.stderr


def test_native_replay_seals_actual_receipts_and_junit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify parent and child measurements plus a helper-only JUnit profile."""
    path, config, output = _replay(tmp_path, monkeypatch)
    shutil.copytree(ROOT / "src/synapse_fleet", tmp_path / "src/synapse_fleet")
    helper = "tests/test_native_console_process_platforms.py"
    (tmp_path / helper).write_text("import os\ndef test_pid():\n    assert os.getpid() > 0\n")
    plan = json.loads(path.read_text())
    plan["batches"].append({"selectors": [helper], "inventory": [helper + "::test_pid"]})
    path.write_text(json.dumps(plan))
    args = ["--plan", str(path), "--config", str(config), "--output", str(output)]
    monkeypatch.setattr(sys, "argv", ["native", "prepare", *args])
    assert main() == 0
    assert (output / "arguments.txt").read_bytes().splitlines(keepends=True) == [
        f"{(output / f'batch-{index}.args').as_posix()}\n".encode() for index in (0, 1, 2)
    ]
    _complete_batches(output)
    monkeypatch.setattr(sys, "argv", ["native", "verify", *args])
    assert main() == 0
    for index, tests in enumerate(([f"{NODES[0]}[one]", f"{NODES[0]}[two]"], [NODES[2]])):
        receipt = json.loads((output / f"receipt-{index}.json").read_text())
        assert receipt["success"] and receipt["completed"] == tests
    ledger = json.loads((output / "native-coverage-ledger.json").read_text())
    assert ledger["identity"] == run_identity(config)
    assert ledger["scope"] == "native-custody"
    assert min(ledger["lines_by_context"].values()) > 0
    assert sorted(ledger["lines_by_context"]) == sorted(
        json.loads((output / f"receipt-{index}.json").read_text())["plan"] for index in (0, 1)
    )
    assert set(ledger["files"]) == {
        file.relative_to(ROOT / "src").as_posix()
        for file in (ROOT / "src/synapse_fleet").rglob("*.py")
    }
    row = ledger["files"]["synapse_fleet/journal_codec.py"]
    assert row["summary"]["covered_lines"] > 0 and row["missing_branches"]
    import synapse_fleet

    installed = Path(synapse_fleet.__file__).resolve().parent.parent
    report = json.loads((output / "coverage.json").read_text())
    assert len(report["files"]) == len(ledger["files"])
    for filename, measurement in report["files"].items():
        package_path = Path(filename).resolve().relative_to(installed)
        observed = ledger["files"][package_path.as_posix()]
        assert observed["executed_lines"] == measurement["executed_lines"]
        assert observed["executed_branches"] == measurement["executed_branches"]
    assert row["executed_lines"] and row["executed_branches"]
    assert ledger["totals"]["missing_lines"] > 0 and str(tmp_path) not in json.dumps(ledger)
    profiles = json.loads((output / "timings.json").read_text())["interpreters"]
    assert set(profiles[NATIVE_LANE]) == {"tests/test_alpha.py", "tests/test_beta.py", helper}


@pytest.mark.parametrize(
    ("case", "message"),
    [
        ("wrong-format", "invalid format"),
        ("wrong-identity", "invalid format"),
        ("empty-groups", "invalid format"),
        ("non-group", "invalid native replay group"),
        ("no-selectors", "invalid native replay group"),
        ("foreign-selector", "invalid native replay group"),
        ("no-inventory", "invalid native replay group"),
        ("non-node", "invalid native replay group"),
        ("repeat-module", "duplicate module"),
        ("line-break", "invalid native replay group"),
        ("surrounding-whitespace", "invalid native replay group"),
    ],
)
def test_native_replay_refuses_invalid_plan_or_actual_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str, message: str
) -> None:
    """Reject malformed plans before execution and reject actual collection drift."""
    path, config, output = _replay(tmp_path, monkeypatch)
    raw = json.loads(path.read_text())
    if case == "wrong-format":
        raw["format"] = True
    elif case == "wrong-identity":
        raw["identity"]["run"] = "older"
    elif case == "empty-groups":
        raw["batches"] = []
    elif case == "non-group":
        raw["batches"][0] = None
    elif case == "no-selectors":
        raw["batches"][0]["selectors"] = []
    elif case == "foreign-selector":
        raw["batches"][0]["selectors"] = ["other/test_alpha.py"]
    elif case == "no-inventory":
        raw["batches"][0]["inventory"] = None
    elif case == "non-node":
        raw["batches"][0]["inventory"] = [1]
    elif case == "repeat-module":
        raw["batches"].append(raw["batches"][0])
    elif case == "line-break":
        raw["batches"][0]["selectors"] = ["tests/test_alpha.py\n--help"]
    else:
        raw["batches"][0]["selectors"] = ["tests/test_alpha.py "]
    path.write_text(json.dumps(raw))
    with pytest.raises(ValueError, match=message):
        prepare_native(path, config, output)
    assert not output.exists()


def test_actual_pytest_refuses_collection_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A changed Windows test function cannot proceed to a timing profile."""
    path, config, output = _replay(tmp_path, monkeypatch)
    prepare_native(path, config, output)
    (tmp_path / "tests/test_beta.py").write_text("def test_c():\n    assert True\n")
    result = _execute_batch(output / "batch-1.args")
    assert result.returncode != 0
    assert "actual pytest collection differs" in result.stderr
    assert not (output / "timings.json").exists()


def test_native_cli_rejects_absent_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An absent native plan cannot issue an accepted timing profile."""
    path, config, output = _replay(tmp_path, monkeypatch)
    path.unlink()
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "native",
            "prepare",
            "--plan",
            str(path),
            "--config",
            str(config),
            "--output",
            str(output),
        ],
    )
    assert main() == 1
    assert "Native custody refused" in capsys.readouterr().err


@pytest.mark.parametrize("selected", [None, [1], ["tests/test_alpha.py::renamed"], False])
def test_native_recording_refuses_corrupt_execution_receipts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, selected: object
) -> None:
    """An actual pytest session with corrupted receipt output cannot refresh history."""
    path, config, output = _replay(tmp_path, monkeypatch)
    (tmp_path / "conftest.py").write_text(
        "import json\nfrom pathlib import Path\nimport pytest\n"
        "@pytest.hookimpl(trylast=True)\ndef pytest_sessionfinish(session):\n"
        "    receipt = Path(session.config.option.ci_shard_output)\n"
        "    data = json.loads(receipt.read_text())\n"
        + ("    data = []\n" if selected is False else f"    data['selected'] = {selected!r}\n")
        + "    receipt.write_text(json.dumps(data))\n"
    )
    prepare_native(path, config, output)
    _complete_batches(output)
    with pytest.raises(ValueError, match="executed native inventory"):
        verify_native(path, config, output)
    assert not (output / "timings.json").exists()


@pytest.mark.parametrize("change", ["identity", "inventory", "success", "completed", "plan"])
def test_native_verification_refuses_changed_execution_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """Native timing custody refuses a mismatched batch or execution receipt."""
    path, config, output = _replay(tmp_path, monkeypatch)
    prepare_native(path, config, output)
    _complete_batches(output)
    if change in {"identity", "inventory"}:
        batch = output / "batch-0.json"
        batch.unlink()
        identity = run_identity(config)
        inventory = [NODES[0]]
        if change == "identity":
            identity["run"] = "other"
        else:
            inventory = [NODES[1]]
        seal_plan(batch, identity, inventory, (inventory,))
        message = "native batch differs"
    else:
        receipt = output / "receipt-0.json"
        data = json.loads(receipt.read_text())
        data[change] = None
        receipt.write_text(json.dumps(data))
        message = "does not confirm"
    with pytest.raises(ValueError, match=message):
        verify_native(path, config, output)
    assert not (output / "timings.json").exists()


@pytest.mark.parametrize(
    ("fault", "message"),
    [
        ("foreign", "differs from the verified batch"),
        ("missing", "differs from the verified batch"),
        ("empty-context", "differs from the verified batch"),
        ("empty", "ordinary nonempty"),
        ("unreadable", "missing or unreadable"),
        ("statements", "requires branch data"),
    ],
)
def test_native_coverage_refuses_unbound_or_damaged_process_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str, message: str
) -> None:
    """Working execution receipts cannot qualify foreign or damaged measurements."""
    path, config, output = _replay(tmp_path, monkeypatch)
    prepare_native(path, config, output)
    if fault == "foreign":
        first = output / "batch-0.args"
        first.write_text(first.read_text().replace("--context=", "--context=foreign-"))
    _complete_batches(output)
    extra = output / ".coverage.child"
    if fault in {"missing", "empty-context"}:
        # Leave the verified receipt intact but remove its actual child observations.
        digest = json.loads((output / "receipt-1.json").read_text())["plan"]
        found = False
        for worker in output.glob(".coverage.*"):
            data = CoverageData(basename=str(worker))
            try:
                data.read()
                if data.measured_contexts() != {digest}:
                    continue
                found = True
                if fault == "empty-context":
                    data.purge_files(data.measured_files())
                    data.write()
                    assert data.measured_contexts() == {digest}
            finally:
                data.close(force=True)
            if fault == "missing":
                worker.rename(tmp_path / worker.name)
        assert found
    elif fault == "statements":
        statement_config = tmp_path / "statements.ini"
        statement_config.write_text("[run]\nbranch = False\n")
        subprocess.run(
            [
                sys.executable,
                "-m",
                "coverage",
                "run",
                f"--rcfile={statement_config}",
                f"--data-file={extra}",
                "tests/test_alpha.py",
            ],
            env={
                k: v for k, v in os.environ.items() if not k.startswith(("COV_CORE_", "COVERAGE_"))
            },
            check=True,
        )
    elif fault != "foreign":
        extra.write_bytes(b"" if fault == "empty" else b"broken coverage database")
    with pytest.raises(ValueError, match=message):
        verify_native(path, config, output)
    assert not (output / "native-coverage-ledger.json").exists()
    assert not (output / "timings.json").exists()
