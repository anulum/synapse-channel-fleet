# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — module mutation gate tests
"""Hold the mutation gate to its operators, its outcomes, its floors and its checkout."""

from __future__ import annotations

import importlib.util
import json
import os
import runpy
import sys
from collections.abc import Callable, Sequence
from fractions import Fraction
from pathlib import Path
from typing import cast

import pytest
from tools import mutation_gate as gate

ROOT = Path(__file__).parents[1]

SAMPLE = """\
def decide(x, flags):
    if x == 1 and flags:
        return True
    return not (x in flags) or x < 0
"""


def test_every_operator_yields_one_mutant_in_source_order() -> None:
    found = [(m.line, m.operator) for m in gate.mutants(SAMPLE)]
    assert found == [
        (2, "And->Or"),
        (2, "Eq->NotEq@0"),
        (3, "True->False"),
        (4, "Or->And"),
        (4, "drop-not"),
        (4, "In->NotIn@0"),
        (4, "Lt->GtE@0"),
    ]
    assert [m.index for m in gate.mutants(SAMPLE)] == list(range(7))


def _decide(directory: Path, source: str) -> Callable[[int, list[int]], bool]:
    """Import ``decide`` from ``source`` written as a module file."""
    path = directory / "sample.py"
    path.write_text(source, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(f"sample_{directory.name}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return cast(Callable[[int, list[int]], bool], module.__dict__["decide"])


@pytest.mark.parametrize(
    ("operator", "x", "flags", "original", "mutated"),
    [
        ("And->Or", 2, [2], False, True),
        ("Eq->NotEq@0", 2, [2], False, True),
        ("True->False", 1, [9], True, False),
        ("Or->And", 2, [], True, False),
        ("drop-not", 2, [], True, False),
        ("In->NotIn@0", 2, [2], False, True),
        ("Lt->GtE@0", 2, [2], False, True),
    ],
)
def test_each_mutant_changes_behaviour_at_its_site(
    tmp_path: Path, operator: str, x: int, flags: list[int], original: bool, mutated: bool
) -> None:
    (mutant,) = (m for m in gate.mutants(SAMPLE) if m.operator == operator)
    (tmp_path / "before").mkdir()
    (tmp_path / "after").mkdir()
    assert _decide(tmp_path / "before", SAMPLE)(x, flags) is original
    assert _decide(tmp_path / "after", gate.mutate(SAMPLE, mutant))(x, flags) is mutated


def test_a_mutant_from_another_source_is_refused() -> None:
    with pytest.raises(ValueError, match="is not in this source"):
        gate.mutate("x = 1\n", gate.Mutant(0, 1, 0, "Eq->NotEq@0"))


def _project(root: Path, test_body: str) -> None:
    """Write a one-module package and one test file under ``root``."""
    (root / "src" / "toy").mkdir(parents=True)
    (root / "src" / "toy" / "__init__.py").write_text("", encoding="utf-8")
    (root / "src" / "toy" / "rules.py").write_text(
        "def positive(x):\n    return x > 0\n", encoding="utf-8"
    )
    (root / "tests").mkdir()
    (root / "tests" / "test_rules.py").write_text(
        "from toy.rules import positive\n\n\ndef test_rules():\n" + test_body, encoding="utf-8"
    )


@pytest.mark.parametrize(
    ("body", "tests", "timeout", "expected"),
    [
        ("    assert positive(1) and not positive(0)\n", ["tests/test_rules.py"], 60.0, "killed"),
        ("    assert positive(1) is not None\n", ["tests/test_rules.py"], 60.0, "survived"),
        ("    pass\n", ["tests/missing.py"], 60.0, "invalid"),
        ("    import time\n    time.sleep(30)\n", ["tests/test_rules.py"], 3.0, "unknown"),
    ],
    ids=["killed", "survived", "invalid", "unknown"],
)
def test_a_spawned_run_classifies_the_mutant(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    body: str,
    tests: list[str],
    timeout: float,
    expected: str,
) -> None:
    """A real child interpreter imports the mutated copy first and reports pytest's status."""
    _project(tmp_path, body)
    (tmp_path / "src" / "toy" / "rules.py").write_text(
        "def positive(x):\n    return x <= 0\n", encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)
    assert gate.run_tests(tmp_path / "src", tests, timeout) == expected


def test_a_spawned_target_run_mutates_a_copy_and_leaves_the_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _project(tmp_path, "    assert positive(1) and not positive(0)\n")
    monkeypatch.chdir(tmp_path)
    target = gate.Target("toy", "src/toy/rules.py", ("tests/test_rules.py",), Fraction(1), 60.0)
    report = gate.run_target(tmp_path, target)
    assert report["baseline"] == "survived"
    assert report["counts"] == {"killed": 1, "survived": 0, "invalid": 0, "unknown": 0}
    assert report["passed"] is True
    assert (tmp_path / "src" / "toy" / "rules.py").read_text(encoding="utf-8").count(">") == 1


def test_a_same_size_mutant_written_in_the_same_second_is_judged_on_its_own_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Bytecode cached by one run must not stand in for the next mutant's source."""
    _project(tmp_path, "    assert positive(1) and not positive(0)\n")
    module = tmp_path / "src" / "toy" / "rules.py"
    stamp = module.stat().st_mtime_ns
    monkeypatch.chdir(tmp_path)
    assert gate.run_tests(tmp_path / "src", ["tests/test_rules.py"], 60.0) == "survived"
    mutant = "def positive(x):\n    return x <= 0"
    assert len(mutant) == len(module.read_text(encoding="utf-8"))
    module.write_text(mutant, encoding="utf-8")
    os.utime(module, ns=(stamp, stamp))
    assert gate.run_tests(tmp_path / "src", ["tests/test_rules.py"], 60.0) == "killed"
    assert not (tmp_path / "src" / "toy" / "__pycache__").exists()


@pytest.mark.parametrize(
    ("exitcode", "outcome"),
    [
        (65, "killed"),
        (64, "survived"),
        (66, "invalid"),
        (68, "invalid"),
        (1, "invalid"),
        (0, "invalid"),
    ],
    ids=[
        "tests-failed",
        "tests-passed",
        "interrupted",
        "usage",
        "crash-before-pytest",
        "bare-zero",
    ],
)
def test_only_an_offset_pytest_status_counts(exitcode: int, outcome: str) -> None:
    assert gate.classify(exitcode) == outcome


class _Scripted:
    """A runner that answers from a list, recording what each mutant looked like."""

    def __init__(self, *outcomes: gate.Outcome) -> None:
        self.outcomes = list(outcomes)
        self.sources: list[str] = []

    def __call__(self, source_root: Path, tests: Sequence[str], timeout: float) -> gate.Outcome:
        self.sources.append((source_root / "toy" / "rules.py").read_text(encoding="utf-8"))
        return self.outcomes.pop(0)


def _toy(root: Path) -> Path:
    module = root / "src" / "toy" / "rules.py"
    module.parent.mkdir(parents=True)
    module.write_text("def both(a, b):\n    return a > 0 and b > 0\n", encoding="utf-8")
    return module


def test_the_kill_rate_leaves_invalid_mutants_out_and_counts_unknown_ones(tmp_path: Path) -> None:
    module = _toy(tmp_path)
    runner = _Scripted("survived", "killed", "survived", "invalid")
    target = gate.Target("toy", "src/toy/rules.py", ("tests",), Fraction(1, 2), 5.0)
    report = gate.run_target(tmp_path, target, runner)
    assert report["counts"] == {"killed": 1, "survived": 1, "invalid": 1, "unknown": 0}
    assert report["kill_rate"] == 0.5
    assert report["passed"] is True
    assert runner.sources[0] == module.read_text(encoding="utf-8")
    assert len(set(runner.sources)) == 4
    assert module.read_text(encoding="utf-8").endswith("a > 0 and b > 0\n")
    unknown = gate.run_target(
        tmp_path, target, _Scripted("survived", "killed", "unknown", "unknown")
    )
    assert unknown["passed"] is False
    nothing = gate.run_target(
        tmp_path, target, _Scripted("survived", "invalid", "invalid", "invalid")
    )
    assert nothing["kill_rate"] == 0.0
    assert nothing["passed"] is False


@pytest.mark.parametrize("baseline", ["killed", "invalid", "unknown"])
def test_no_mutant_runs_unless_the_unmutated_copy_passes(
    tmp_path: Path, baseline: gate.Outcome
) -> None:
    _toy(tmp_path)
    runner = _Scripted(baseline)
    target = gate.Target("toy", "src/toy/rules.py", ("tests",), Fraction(0), 5.0)
    report = gate.run_target(tmp_path, target, runner)
    assert report["baseline"] == baseline
    assert report["mutants"] == []
    assert report["passed"] is False
    assert len(runner.sources) == 1


def test_the_child_runs_pytest_quietly_on_the_mutated_copy_first(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    redirected: list[tuple[int, int]] = []
    arguments: list[list[str]] = []
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setattr(sys, "dont_write_bytecode", False)
    monkeypatch.setattr(os, "open", lambda path, flags: 99 if path == os.devnull else -1)
    monkeypatch.setattr(os, "dup2", lambda source, target: redirected.append((source, target)))

    def fail(argv: list[str]) -> int:
        arguments.append(argv)
        return 1

    monkeypatch.setattr(pytest, "main", fail)
    with pytest.raises(SystemExit) as raised:
        gate._child(str(tmp_path), str(ROOT), ["tests/test_x.py"])
    assert raised.value.code == gate.PYTEST_STATUS_OFFSET + 1
    assert sys.path[0] == str(tmp_path)
    assert sys.dont_write_bytecode is True
    assert redirected == [(99, 1), (99, 2)]
    assert arguments[0][-1] == "tests/test_x.py"
    assert f"--rootdir={ROOT}" in arguments[0]


_CONFIG = """\
[[target]]
name = "toy"
module = "src/toy/rules.py"
tests = ["tests"]
floor = "1/2"
timeout = 5
"""


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "names no target"),
        ("[[target]]\nname = 'toy'\n", "incomplete"),
        (_CONFIG.replace('tests = ["tests"]', "tests = []"), "needs tests"),
        (_CONFIG.replace('"1/2"', '"3/2"'), "floor in"),
    ],
    ids=["empty", "incomplete", "no-tests", "floor"],
)
def test_an_unusable_configuration_is_refused(tmp_path: Path, text: str, message: str) -> None:
    config = tmp_path / "targets.toml"
    config.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        gate.load_targets(config)


def test_the_command_writes_a_report_per_target_and_applies_the_floor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _toy(tmp_path)
    config = tmp_path / "targets.toml"
    config.write_text(_CONFIG, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    arguments = ["--config", str(config), "--report", "out"]
    assert gate.main(arguments, _Scripted("survived", "killed", "survived", "invalid")) == 0
    report = json.loads((tmp_path / "out" / "toy.json").read_text(encoding="utf-8"))
    assert report["kill_rate"] == 0.5
    assert "toy: PASS kill rate 0.5000" in capsys.readouterr().out
    assert gate.main(arguments, _Scripted("survived", "survived", "survived", "killed")) == 1
    assert "toy: FAIL" in capsys.readouterr().out
    assert gate.main([*arguments, "--target", "other"], _Scripted()) == 0


def test_a_missing_configuration_fails_the_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        ["mutation_gate.py", "--config", str(tmp_path / "none.toml"), "--report", str(tmp_path)],
    )
    with pytest.raises(SystemExit) as raised:
        runpy.run_path(str(ROOT / "tools" / "mutation_gate.py"), run_name="__main__")
    assert raised.value.code == 2
    assert "mutation gate: FAIL" in capsys.readouterr().err
