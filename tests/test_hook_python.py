# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — interpreter resolution tests
from __future__ import annotations

import importlib.util
import os
import stat
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).parents[1]


def _load_tool(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


TOOL = _load_tool("hook_python")


def _stub_interpreter(path: Path, *, exit_code: int = 0) -> Path:
    """Write a real executable that reports its own identity and exits."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'#!/bin/sh\necho "$0 $*"\nexit {exit_code}\n', encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_override_is_authoritative_over_a_present_repository_environment(tmp_path: Path) -> None:
    venv = _stub_interpreter(tmp_path / ".venv" / "bin" / "python")
    override = _stub_interpreter(tmp_path / "elsewhere" / "python")

    resolved = TOOL.resolve_python(tmp_path, {TOOL.PYTHON_OVERRIDE_ENV: str(override)})

    assert resolved == override
    assert resolved != venv


def test_relative_override_resolves_against_the_repository_root(tmp_path: Path) -> None:
    _stub_interpreter(tmp_path / "elsewhere" / "python")

    resolved = TOOL.resolve_python(tmp_path, {TOOL.PYTHON_OVERRIDE_ENV: "elsewhere/python"})

    assert resolved == tmp_path / "elsewhere" / "python"


def test_override_fails_closed_instead_of_degrading_to_another_interpreter(tmp_path: Path) -> None:
    _stub_interpreter(tmp_path / ".venv" / "bin" / "python")
    missing = tmp_path / "absent" / "python"

    with pytest.raises(TOOL.PythonResolutionError, match=TOOL.PYTHON_OVERRIDE_ENV):
        TOOL.resolve_python(tmp_path, {TOOL.PYTHON_OVERRIDE_ENV: str(missing)})


def test_posix_repository_environment_precedes_the_running_interpreter(tmp_path: Path) -> None:
    venv = _stub_interpreter(tmp_path / ".venv" / "bin" / "python")

    assert TOOL.resolve_python(tmp_path, {}) == venv


def test_windows_repository_environment_is_resolved(tmp_path: Path) -> None:
    windows = _stub_interpreter(tmp_path / ".venv" / "Scripts" / "python.exe")

    assert TOOL.resolve_python(tmp_path, {}) == windows


def test_fallback_is_used_when_the_repository_has_no_environment(tmp_path: Path) -> None:
    fallback = _stub_interpreter(tmp_path / "runner" / "python")

    assert TOOL.resolve_python(tmp_path, {}, fallback=fallback) == fallback


def test_resolution_fails_when_no_candidate_and_no_fallback_are_executable(
    tmp_path: Path,
) -> None:
    unusable = tmp_path / "runner" / "python"
    unusable.parent.mkdir(parents=True)
    unusable.write_text("not executable\n", encoding="utf-8")

    with pytest.raises(TOOL.PythonResolutionError, match="no executable Python interpreter"):
        TOOL.resolve_python(tmp_path, {}, fallback=unusable)


def test_a_directory_is_not_accepted_as_an_interpreter(tmp_path: Path) -> None:
    directory = tmp_path / ".venv" / "bin" / "python"
    directory.mkdir(parents=True)
    fallback = _stub_interpreter(tmp_path / "runner" / "python")

    assert TOOL.resolve_python(tmp_path, {}, fallback=fallback) == fallback


def test_the_process_environment_is_consulted_when_none_is_supplied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    override = _stub_interpreter(tmp_path / "elsewhere" / "python")
    monkeypatch.setitem(os.environ, TOOL.PYTHON_OVERRIDE_ENV, str(override))

    assert TOOL.resolve_python(tmp_path) == override


def test_main_runs_the_arguments_under_the_resolved_interpreter(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    venv = _stub_interpreter(tmp_path / ".venv" / "bin" / "python")

    assert TOOL.main(["-m", "mypy"], root=tmp_path) == 0

    assert f"{venv} -m mypy" in capfd.readouterr().out


def test_main_propagates_the_child_exit_status(tmp_path: Path) -> None:
    _stub_interpreter(tmp_path / ".venv" / "bin" / "python", exit_code=3)

    assert TOOL.main(["-m", "mypy"], root=tmp_path) == 3


def test_main_refuses_an_empty_argument_list(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    assert TOOL.main([], root=tmp_path) == 2
    assert "usage:" in capfd.readouterr().err


def test_main_reports_an_unresolvable_interpreter_without_running_anything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "absent" / "python"
    monkeypatch.setitem(os.environ, TOOL.PYTHON_OVERRIDE_ENV, str(missing))

    assert TOOL.main(["-m", "mypy"], root=tmp_path) == 2

    assert TOOL.PYTHON_OVERRIDE_ENV in capfd.readouterr().err


def test_main_defaults_to_the_process_arguments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    venv = _stub_interpreter(tmp_path / ".venv" / "bin" / "python")
    monkeypatch.setattr(sys, "argv", ["hook_python.py", "-c", "pass"])

    assert TOOL.main(root=tmp_path) == 0

    assert f"{venv} -c pass" in capfd.readouterr().out
