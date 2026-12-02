# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — shared plan and JUnit regression tests
"""Prove exact shard ownership, bounded reports and planning advisories."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from tools.ci_shard_plan import junit_durations, load_plan, write_plan

ROOT = Path(__file__).resolve().parents[1]

IDENTITY = {
    "source": "a" * 40,
    "run": "123",
    "attempt": "2",
    "python": "3.12",
    "platform": "linux",
    "configuration": "b" * 64,
}
NODES = ("test_a.py::test_one", "test_a.py::test_two", "test_b.py::test_other")


def test_cold_plan_is_immutable_and_even(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Write one announced cold plan without permitting its replacement."""
    path = tmp_path / "subfolder/plan.json"
    write_plan(path, IDENTITY, NODES[::-1], 2, {"test_removed.py": 23})
    plan = load_plan(path)
    assert plan.digest == hashlib.sha256(path.read_bytes()).hexdigest()
    assert plan.identity == IDENTITY
    assert plan.inventory == NODES
    assert plan.shards == (NODES[:2], NODES[2:])
    assert "cold plan" in capsys.readouterr().out
    with pytest.raises(FileExistsError):
        write_plan(path, IDENTITY, NODES, 2, {})


def test_plans_load_on_an_interpreter_without_defusedxml(tmp_path: Path) -> None:
    """The bare CI setup interpreter loads and checks plans; only JUnit reading needs defusedxml."""
    path = tmp_path / "plan.json"
    write_plan(path, IDENTITY, NODES, 2, {})
    probe = (
        "import sys\n"
        "sys.modules['defusedxml'] = None\n"
        "sys.modules['defusedxml.ElementTree'] = None\n"
        "from pathlib import Path\n"
        "import tools.ci_shard_native\n"
        "from tools.ci_shard_plan import load_plan\n"
        "print(len(load_plan(Path(sys.argv[1])).shards))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe, str(path)],
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(ROOT)},
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "2"


@pytest.mark.parametrize(
    ("durations", "expected"),
    [
        ([300, 300, 300, 300], "projected shard seconds"),
        ([700, 650, 500, 400], "3 shards would meet the target"),
        ([700, 700, 700, 700], "4 shards would meet the target"),
        ([950, 400, 300, 250], "no whole-module split can reach the target"),
        ([899] * 130, "no whole-module split can reach the target"),
        ([600, 600], "projected shard seconds"),
    ],
)
def test_growth_advice_uses_current_projection(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    durations: list[int],
    expected: str,
) -> None:
    """Use measured durations to recommend a count or name an indivisible bottleneck."""
    costs = {f"test_{index}.py": seconds for index, seconds in enumerate(durations)}
    nodes = [f"{module}::test_case" for module in costs]
    write_plan(tmp_path / "plan.json", IDENTITY, nodes, 2, costs)
    announcement = capsys.readouterr().out
    assert expected in announcement
    if "target" in expected:
        assert "::warning::" in announcement and "test_0.py" in announcement


@pytest.mark.parametrize(
    ("field", "value", "expected"),
    [
        ("format", True, "format"),
        ("identity", [], "identity"),
        ("identity", {**IDENTITY, "run": ""}, "identity"),
        ("identity", {**IDENTITY, "source": "HEAD"}, "identity"),
        ("identity", {**IDENTITY, "configuration": "changed"}, "identity"),
        ("identity", {**IDENTITY, "python": "latest"}, "identity"),
        ("inventory", [], "inventory"),
        ("inventory", [None], "inventory"),
        ("inventory", ["test_a.py"], "inventory"),
        ("inventory", ["../test_a.py::test_outside"], "module duration"),
        ("inventory", NODES[::-1], "inventory"),
        ("shards", [], "population"),
        ("shards", [None], "inventory"),
        ("shards", [[NODES[0]], [NODES[0], NODES[2]]], "omitted or duplicated"),
        ("shards", [[NODES[0]], list(NODES[1:])], "split a test module"),
    ],
)
def test_plan_refuses_invalid_wire_fields(
    tmp_path: Path, field: str, value: object, expected: str
) -> None:
    """Fail closed on malformed identities, inventory and cross-shard module splits."""
    path = tmp_path / "plan.json"
    write_plan(path, IDENTITY, NODES, 2, {})
    raw = json.loads(path.read_text())
    raw[field] = value
    path.write_text(json.dumps(raw))
    with pytest.raises(ValueError, match=expected):
        load_plan(path)


def test_junit_aggregates_actual_case_seconds(tmp_path: Path) -> None:
    """Use complete phase durations and retain valid skips as observed cases."""
    path = tmp_path / "junit.xml"
    path.write_text(
        '<testsuites><testsuite><testcase file="test_a.py" time="0.125"/>'
        '<testcase file="test_a.py" time="1.25"><skipped/></testcase>'
        '<testcase file="test_b.py" time="3"/></testsuite></testsuites>'
    )
    assert junit_durations(path, NODES) == {"test_a.py": 1.375, "test_b.py": 3}


def test_windows_junit_paths_match_posix_pytest_collection(tmp_path: Path) -> None:
    """Normalize pytest's native Windows file attribute to its portable node ID."""
    path = tmp_path / "junit.xml"
    path.write_text('<testsuite><testcase file="tests\\test_a.py" time="0.5"/></testsuite>')
    assert junit_durations(path, ["tests/test_a.py::test_case"]) == {"tests/test_a.py": 0.5}


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("missing", "ordinary"),
        ("symlink", "ordinary"),
        ("oversize", "byte limit"),
        ("doctype", "document type"),
        ("bad-xml", "malformed"),
        ("error", "failed case"),
        ("failure", "failed case"),
        ("nan", "module duration"),
        ("recordless", "case counts"),
        ("foreign", "case counts"),
        ("overflow", "module duration"),
    ],
)
def test_junit_refuses_wrong_or_unsafe_evidence(tmp_path: Path, case: str, expected: str) -> None:
    """Reject unavailable reports, broken XML, nonfinite values and foreign observations."""
    path = tmp_path / "junit.xml"
    content = {
        "oversize": " " * (16 * 1024 * 1024 + 1),
        "doctype": '<!DOCTYPE root [<!ENTITY alias "value">]><root/>',
        "bad-xml": "<unclosed>",
        "error": "<testcase><error/></testcase>",
        "failure": "<testcase><failure/></testcase>",
        "nan": '<testcase file="test_b.py" time="nan"/>',
        "recordless": "<testcases/>",
        "foreign": '<testcase file="test_extra.py" time="1"/>',
        "overflow": (
            '<root><testcase file="test_a.py" time="86400"/>'
            '<testcase file="test_a.py" time="1"/>'
            '<testcase file="test_b.py" time="1"/></root>'
        ),
    }
    if case == "symlink":
        report = tmp_path / "real.xml"
        report.write_text("<root/>")
        path.symlink_to(report)
    elif case != "missing":
        path.write_text(content[case])
    with pytest.raises(ValueError, match=expected):
        junit_durations(path, NODES)
