# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — combined Linux and Windows coverage ledger tests
"""Hold the combined ledger to one source, every interpreter, the union and its floor."""

from __future__ import annotations

import hashlib
import json
import runpy
import sys
from pathlib import Path
from typing import Any

import pytest
from tools import ci_coverage_ledger as TOOL

ROOT = Path(__file__).parents[1]
SOURCE = "a" * 40
LEGACY = "synapse_fleet/nt_file_ops.py"
OTHER = "synapse_fleet/other.py"
TEXT = b"first = 1\nsecond = 2\nthird = 3\nfourth = 4\n"


def _checkout(tmp_path: Path) -> Path:
    checkout = tmp_path / "checkout"
    for name in (LEGACY, OTHER):
        path = checkout / "src" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(TEXT)
    return checkout


def _digest(*, crlf: bool = False) -> str:
    return hashlib.sha256(TEXT.replace(b"\n", b"\r\n") if crlf else TEXT).hexdigest()


def _entry(
    executed: list[int],
    missing: list[int],
    taken: list[list[int]],
    untaken: list[list[int]],
    *,
    crlf: bool = False,
) -> dict[str, Any]:
    return {
        "sha256": _digest(crlf=crlf),
        "executed_lines": executed,
        "missing_lines": missing,
        "executed_branches": taken,
        "missing_branches": untaken,
    }


def _ledger(
    root: Path,
    artifact: str,
    platform: str,
    python: str,
    files: dict[str, Any],
    *,
    native: bool = False,
    source: str = SOURCE,
) -> Path:
    document: dict[str, Any] = {
        "format": 1,
        "identity": {"source": source, "platform": platform, "python": python},
        "files": files,
    }
    if native:
        document["scope"] = "native-custody"
    path = root / artifact / (TOOL.NATIVE_LEDGER if native else TOOL.PACKAGE_LEDGER)
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _complete(tmp_path: Path, **override: Any) -> Path:
    """Two Linux interpreters miss line 4 and one arc that the Windows run covers."""
    root = tmp_path / "ledgers"
    linux = {
        LEGACY: _entry([1, 2, 3], [4], [[1, 2]], [[1, 3]]),
        OTHER: _entry([1, 2, 3, 4], [], [[1, 2]], []),
    }
    windows = {
        LEGACY: _entry([1, 4], [2, 3], [[1, 3]], [[1, 2]], crlf=True),
        OTHER: _entry([1, 2, 3, 4], [], [[1, 2]], [], crlf=True),
    }
    _ledger(root, "linux-3.11", "linux", "3.11", override.get("linux311", linux))
    _ledger(root, "linux-3.12", "linux", "3.12", override.get("linux312", linux))
    _ledger(root, "windows-3.12", "win32", "3.12", override.get("windows", windows), native=True)
    return root


def _combine(root: Path, tmp_path: Path, floor: float = 100.0) -> dict[str, object]:
    return TOOL.combine_ledgers(
        root, source=SOURCE, pythons=["3.11", "3.12"], floor=floor, checkout=_checkout(tmp_path)
    )


def test_the_union_covers_what_any_platform_ran(tmp_path: Path) -> None:
    ledger = _combine(_complete(tmp_path), tmp_path)
    files: Any = ledger["files"]
    assert files[LEGACY]["executed_lines"] == [1, 2, 3, 4]
    assert files[LEGACY]["missing_lines"] == []
    assert files[LEGACY]["executed_branches"] == [[1, 2], [1, 3]]
    assert files[LEGACY]["missing_branches"] == []
    assert files[LEGACY]["sha256"] == _digest()
    assert ledger["totals"] == {"covered": 11, "possible": 11}
    assert ledger["identity"] == {
        "source": SOURCE,
        "pythons": ["3.11", "3.12"],
        "native": "windows",
    }


def test_a_legacy_gap_counts_against_the_floor_but_is_allowed(tmp_path: Path) -> None:
    windows = {
        LEGACY: _entry([1], [2, 3, 4], [], [[1, 2], [1, 3]], crlf=True),
        OTHER: _entry([1, 2, 3, 4], [], [[1, 2]], [], crlf=True),
    }
    root = _complete(tmp_path, windows=windows)
    ledger = _combine(root, tmp_path, floor=81.81)
    files: Any = ledger["files"]
    assert files[LEGACY]["missing_lines"] == [4]
    assert files[LEGACY]["missing_branches"] == [[1, 3]]
    assert ledger["totals"] == {"covered": 9, "possible": 11}
    with pytest.raises(ValueError, match="9/11 is below 81.82%"):
        _combine(root, tmp_path / "again", floor=81.82)


def test_a_gap_outside_the_legacy_files_is_refused(tmp_path: Path) -> None:
    linux = {
        LEGACY: _entry([1, 2, 3, 4], [], [[1, 2], [1, 3]], []),
        OTHER: _entry([1, 2, 3], [4], [[1, 2]], []),
    }
    windows = {
        LEGACY: _entry([1, 2, 3, 4], [], [], [], crlf=True),
        OTHER: _entry([1, 2, 3], [4], [], [], crlf=True),
    }
    root = _complete(tmp_path, linux311=linux, linux312=linux, windows=windows)
    with pytest.raises(ValueError, match="other.py requires 100%"):
        _combine(root, tmp_path, floor=0)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ("foreign", "measures 'bbbbbbbbbb"),
        ("extra-native", "expected Linux ledgers"),
        ("darwin", "neither a Linux package nor a Windows native ledger"),
        ("crlf-on-linux", "not measured from the checked-out source"),
        ("files", "ledgers name different files"),
        ("format", "is not a format 1 ledger"),
    ],
)
def test_inconsistent_ledgers_are_refused(tmp_path: Path, change: str, message: str) -> None:
    root = _complete(tmp_path)
    if change == "foreign":
        _ledger(root, "linux-3.13", "linux", "3.13", {}, source="b" * 40)
    elif change == "extra-native":
        _ledger(root, "windows-again", "win32", "3.12", {}, native=True)
    elif change == "darwin":
        _ledger(root, "macos", "darwin", "3.12", {})
    elif change == "crlf-on-linux":
        path = root / "linux-3.12" / TOOL.PACKAGE_LEDGER
        document = json.loads(path.read_text(encoding="utf-8"))
        document["files"][OTHER]["sha256"] = _digest(crlf=True)
        path.write_text(json.dumps(document), encoding="utf-8")
    elif change == "files":
        path = root / "linux-3.12" / TOOL.PACKAGE_LEDGER
        document = json.loads(path.read_text(encoding="utf-8"))
        del document["files"][OTHER]
        path.write_text(json.dumps(document), encoding="utf-8")
    else:
        (root / "linux-3.12" / TOOL.PACKAGE_LEDGER).write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        TOOL.combine_ledgers(
            root,
            source=SOURCE,
            pythons=["3.11", "3.12"] + (["3.13"] if change == "foreign" else []),
            floor=0,
            checkout=_checkout(tmp_path),
        )


def test_a_missing_interpreter_or_native_ledger_is_refused(tmp_path: Path) -> None:
    root = _complete(tmp_path)
    with pytest.raises(ValueError, match=r"expected Linux ledgers for \['3.11', '3.12', '3.13'\]"):
        TOOL.combine_ledgers(
            root,
            source=SOURCE,
            pythons=["3.11", "3.12", "3.13"],
            floor=0,
            checkout=_checkout(tmp_path),
        )
    (root / "windows-3.12" / TOOL.NATIVE_LEDGER).unlink()
    with pytest.raises(ValueError, match="and 0"):
        _combine(root, tmp_path / "again", floor=0)


def test_a_symlinked_ledger_or_checkout_file_is_refused(tmp_path: Path) -> None:
    root = _complete(tmp_path)
    ledger = root / "linux-3.12" / TOOL.PACKAGE_LEDGER
    real = tmp_path / "real.json"
    ledger.rename(real)
    ledger.symlink_to(real)
    with pytest.raises(ValueError, match="must be an ordinary file"):
        _combine(root, tmp_path, floor=0)
    ledger.unlink()
    real.rename(ledger)
    checkout = _checkout(tmp_path / "second")
    (checkout / "src" / OTHER).unlink()
    with pytest.raises(ValueError, match="other.py is not an ordinary file of the checkout"):
        TOOL.combine_ledgers(
            root, source=SOURCE, pythons=["3.11", "3.12"], floor=0, checkout=checkout
        )


def test_nothing_measurable_is_refused(tmp_path: Path) -> None:
    empty = {LEGACY: _entry([], [], [], []), OTHER: _entry([], [], [], [])}
    windows = {
        LEGACY: _entry([], [], [], [], crlf=True),
        OTHER: _entry([], [], [], [], crlf=True),
    }
    root = _complete(tmp_path, linux311=empty, windows=windows)
    path = root / "linux-3.12" / TOOL.PACKAGE_LEDGER
    document = json.loads(path.read_text(encoding="utf-8"))
    document["files"] = empty
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ValueError, match="no measurable statements"):
        _combine(root, tmp_path, floor=0)


def _arguments(root: Path, checkout: Path, output: Path, floor: str) -> list[str]:
    return [
        "combine",
        "--root",
        str(root),
        "--source",
        SOURCE,
        "--python",
        "3.11",
        "3.12",
        "--fail-under",
        floor,
        "--checkout",
        str(checkout),
        "--output",
        str(output),
    ]


def test_the_command_writes_the_ledger_once_and_reports(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _complete(tmp_path)
    checkout = _checkout(tmp_path)
    output = tmp_path / "combined" / "coverage-ledger.json"
    assert TOOL.main(_arguments(root, checkout, output, "100")) == 0
    assert "combined coverage: 100.0000% (11/11)" in capsys.readouterr().out
    assert json.loads(output.read_text(encoding="utf-8"))["scope"] == "combined"
    assert TOOL.main(_arguments(root, checkout, output, "100")) == 1
    assert "FAIL" in capsys.readouterr().err


def test_codecov_gets_the_lines_and_branches_of_the_certified_ledger(tmp_path: Path) -> None:
    """A line counts as partly covered only when a branch of it was never taken."""
    root = _complete(
        tmp_path,
        windows={
            LEGACY: _entry([1], [2, 3, 4], [], [[1, 2], [1, 3]], crlf=True),
            OTHER: _entry([1, 2, 3, 4], [], [[1, 2]], [], crlf=True),
        },
    )
    ledger = _combine(root, tmp_path, floor=50.0)
    assert TOOL.codecov_report(ledger, source=SOURCE) == {
        "coverage": {
            f"src/{LEGACY}": {"1": "1/2", "2": 1, "3": 1, "4": 0},
            f"src/{OTHER}": {"1": 1, "2": 1, "3": 1, "4": 1},
        }
    }


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"format": 2}, "only a combined format 1 ledger"),
        ({"scope": "native-custody"}, "only a combined format 1 ledger"),
        ({"identity": {"source": "b" * 40}}, "the ledger measures"),
        ({"identity": {}}, "the ledger measures None"),
    ],
)
def test_codecov_gets_no_other_ledger(
    tmp_path: Path, change: dict[str, object], message: str
) -> None:
    ledger = _combine(_complete(tmp_path), tmp_path) | change
    with pytest.raises(ValueError, match=message):
        TOOL.codecov_report(ledger, source=SOURCE)


def test_the_command_writes_the_report_for_codecov_once(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ledger = tmp_path / "combined" / "coverage-ledger.json"
    checkout = _checkout(tmp_path)
    assert TOOL.main(_arguments(_complete(tmp_path), checkout, ledger, "100")) == 0
    output = tmp_path / "codecov.json"
    command = ["codecov", "--ledger", str(ledger), "--source", SOURCE, "--output", str(output)]
    assert TOOL.main(command) == 0
    assert "combined coverage: 2 files written for Codecov" in capsys.readouterr().out
    assert list(json.loads(output.read_text(encoding="utf-8"))) == ["coverage"]
    assert TOOL.main(command) == 1
    assert "FAIL" in capsys.readouterr().err


def test_the_script_entry_reports_a_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "empty"
    root.mkdir()
    arguments = _arguments(root, tmp_path, tmp_path / "out.json", "100")
    monkeypatch.setattr(sys, "argv", ["ci_coverage_ledger.py", *arguments])
    with pytest.raises(SystemExit) as raised:
        runpy.run_path(str(ROOT / "tools" / "ci_coverage_ledger.py"), run_name="__main__")
    assert raised.value.code == 1
    assert "expected Linux ledgers" in capsys.readouterr().err
