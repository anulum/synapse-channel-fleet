# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — test items report their own module
"""Keep every test item located in its own module, as the CI shard seal requires.

The seal sums JUnit durations per test module and refuses a ``file`` outside the
repository. A Hypothesis state machine's generated ``TestCase`` reports
``hypothesis/stateful.py`` as its file, so a test module runs a state machine
through ``run_state_machine_as_test`` inside a plain test function instead.
"""

from __future__ import annotations

import re
from pathlib import Path

TESTS = Path(__file__).parent
_EXPOSED_TESTCASE = re.compile(
    r"^\w+\s*=\s*\w+\.TestCase\s*$|^\w+\.TestCase\.settings\s*=", re.MULTILINE
)


def test_no_test_module_exposes_a_generated_testcase() -> None:
    offenders = sorted(
        path.relative_to(TESTS).as_posix()
        for path in TESTS.rglob("test_*.py")
        if _EXPOSED_TESTCASE.search(path.read_text(encoding="utf-8"))
    )
    assert offenders == []


def test_the_pattern_recognises_an_exposed_testcase() -> None:
    assert _EXPOSED_TESTCASE.search("test_lifecycle = Lifecycle.TestCase\n")
    assert _EXPOSED_TESTCASE.search("Lifecycle.TestCase.settings = settings()\n")
    assert not _EXPOSED_TESTCASE.search("class Case(unittest.TestCase):\n")
