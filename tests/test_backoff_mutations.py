# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — targeted mutation tests for bounded delays
"""Measure whether the schedule tests detect individual policy regressions."""

import os
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from defusedxml import ElementTree

import synapse_fleet

_CONTRACT = Path(__file__).with_name("test_backoff_delays.py")
_PACKAGE = Path(synapse_fleet.__file__).parent


def _check_schedule(module: str, schedule: str, before: str, after: str) -> None:
    """Run the real contract on an isolated copy and require a specific verdict."""
    with TemporaryDirectory() as directory:
        root = Path(directory)
        copy = shutil.copytree(
            _PACKAGE, root / "synapse_fleet", ignore=shutil.ignore_patterns("__pycache__", "*.pyc")
        )
        shutil.copyfile(_CONTRACT, root / _CONTRACT.name)
        source = copy / f"{module}.py"
        if before:
            original = source.read_text(encoding="utf-8")
            assert original.count(before) == 1, f"stale mutation for {module}: {before}"
            source.write_text(original.replace(before, after), encoding="utf-8")
        name = f"test_{schedule}_schedule"
        # The original contracts run in the parent under normal coverage.
        # Mutated copies have different source lines and disappear on cleanup.
        env = dict(os.environ, PYTEST_DISABLE_PLUGIN_AUTOLOAD="1", PYTEST_ADDOPTS="")
        env.pop("COVERAGE_PROCESS_CONFIG", None)
        env.pop("COVERAGE_PROCESS_START", None)
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "pytest",
                "-q",
                "--assert=plain",
                "-p",
                "no:cacheprovider",
                "--junitxml=result.xml",
                f"{_CONTRACT.name}::{name}",
            ],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        details = result.stdout + result.stderr
        assert result.returncode == (1 if before else 0), details
        report = ElementTree.parse(root / "result.xml")
        (case,) = report.iter("testcase")
        assert case.get("name") == name
        assert case.find("error") is None and case.find("skipped") is None, details
        if before:
            (failure,) = case.findall("failure")
            assert failure.get("message", "").startswith(
                f"AssertionError: {schedule} schedule mismatch "
            ), details
        else:
            assert case.find("failure") is None, details


@pytest.mark.parametrize(
    ("module", "schedule", "initial", "index", "maximum"),
    [
        ("sync_daemon", "poll", "initial", "consecutive_failures", "maximum"),
        ("claim_forwarding", "retry", "initial_backoff", "retry_index", "max_backoff"),
    ],
)
def test_delay_mutations(
    module: str, schedule: str, initial: str, index: str, maximum: str
) -> None:
    """Require a clean control before testing each change independently."""
    _check_schedule(module, schedule, "", "")
    for before, after in (
        (f"self.{initial} * self.factor", "1.0 * self.factor"),
        (f"self.factor ** ({index} - 1)", f"self.factor ** {index}"),
        (f"return min(candidate, self.{maximum})", "return candidate"),
        (
            f"except OverflowError:\n            return self.{maximum}",
            f"except OverflowError:\n            return self.{initial}",
        ),
    ):
        _check_schedule(module, schedule, before, after)
