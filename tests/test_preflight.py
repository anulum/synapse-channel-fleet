# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — local preflight tests
"""Hold the preflight to its stages, its order, its exit statuses and its entry point."""

from __future__ import annotations

import importlib
import importlib.util
import runpy
import sys
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

ROOT = Path(__file__).parents[1]


def _load_tool(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


TOOL = _load_tool("preflight")


class _Recorder:
    """A stand-in pre-commit entry that records its arguments and answers in turn."""

    def __init__(self, *statuses: int) -> None:
        self.calls: list[list[str]] = []
        self._statuses = list(statuses)

    def __call__(self, argv: Sequence[str] | None) -> int:
        assert argv is not None
        self.calls.append(list(argv))
        return self._statuses.pop(0)


def test_the_stages_run_the_commit_hooks_then_the_push_hooks_over_all_files() -> None:
    assert [stage.name for stage in TOOL.STAGES] == ["commit", "push"]
    for stage in TOOL.STAGES:
        assert stage.arguments[:2] == ("run", "--all-files")
    assert TOOL.STAGES[1].arguments[-2:] == ("--hook-stage", "pre-push")


def test_every_stage_runs_and_a_clean_run_passes(capsys: pytest.CaptureFixture[str]) -> None:
    entry = _Recorder(0, 0)
    assert TOOL.main([], entry=entry) == 0
    assert entry.calls == [list(stage.arguments) for stage in TOOL.STAGES]
    output = capsys.readouterr().out
    assert "preflight: commit: PASS" in output
    assert "preflight: push: PASS" in output


def test_a_failed_stage_does_not_stop_the_next_and_fails_the_run(
    capsys: pytest.CaptureFixture[str],
) -> None:
    entry = _Recorder(1, 0)
    assert TOOL.main([], entry=entry) == 1
    assert len(entry.calls) == 2
    output = capsys.readouterr().out
    assert "preflight: commit: FAIL (1)" in output
    assert "preflight: push: PASS" in output


@pytest.mark.parametrize("name", ["commit", "push"])
def test_one_stage_runs_alone(name: str) -> None:
    entry = _Recorder(0)
    assert TOOL.main(["--stage", name], entry=entry) == 0
    (stage,) = (stage for stage in TOOL.STAGES if stage.name == name)
    assert entry.calls == [list(stage.arguments)]


def test_list_prints_the_stages_and_runs_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    entry = _Recorder()
    assert TOOL.main(["--list"], entry=entry) == 0
    assert entry.calls == []
    lines = capsys.readouterr().out.splitlines()
    assert lines == [
        "commit: pre-commit run --all-files --show-diff-on-failure",
        "push: pre-commit run --all-files --hook-stage pre-push",
    ]


def test_an_unknown_stage_is_refused() -> None:
    with pytest.raises(ValueError, match="unknown preflight stage: deploy"):
        TOOL.select("deploy")
    with pytest.raises(SystemExit) as raised:
        TOOL.main(["--stage", "deploy"], entry=_Recorder())
    assert raised.value.code == 2


def test_the_installed_entry_point_is_pre_commit_main(monkeypatch: pytest.MonkeyPatch) -> None:
    entry = _Recorder(0, 0)
    seen: list[str] = []

    def fake_import(name: str) -> SimpleNamespace:
        seen.append(name)
        return SimpleNamespace(main=entry)

    monkeypatch.setattr(TOOL.importlib, "import_module", fake_import)
    assert TOOL.load_pre_commit() is entry
    assert TOOL.main([]) == 0
    assert seen == ["pre_commit.main", "pre_commit.main"]


def test_a_missing_pre_commit_exits_2_with_the_reason(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def missing(name: str) -> ModuleType:
        raise ModuleNotFoundError(name)

    monkeypatch.setattr(TOOL.importlib, "import_module", missing)
    with pytest.raises(TOOL.PreCommitMissingError, match="requirements-dev.txt"):
        TOOL.load_pre_commit()
    assert TOOL.main([]) == 2
    assert "pre-commit is not installed" in capsys.readouterr().err


def test_the_script_entry_exits_with_the_run_status(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = ModuleType("pre_commit.main")
    fake.__dict__["main"] = _Recorder(0)
    monkeypatch.setitem(sys.modules, "pre_commit.main", fake)
    monkeypatch.setattr(sys, "argv", [str(ROOT / "tools" / "preflight.py"), "--stage", "commit"])
    with pytest.raises(SystemExit) as raised:
        runpy.run_path(str(ROOT / "tools" / "preflight.py"), run_name="__main__")
    assert raised.value.code == 0
