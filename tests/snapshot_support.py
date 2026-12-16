# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — reviewed snapshots of operator reports
"""Compare operator reports with reviewed snapshots in ``tests/snapshots/``.

A snapshot is the exact text a report renders for a fixed input. A change to a
report fails its test with a unified diff against the snapshot. After review,
``FLEET_UPDATE_SNAPSHOTS=1`` rewrites the snapshots of the tests that run, and
the changed snapshot files go into the same commit as the change that moved
them. CI never sets the variable, so a missing or stale snapshot always fails.
"""

from __future__ import annotations

import difflib
import os
import re
from pathlib import Path

import pytest

SNAPSHOTS = Path(__file__).parent / "snapshots"
UPDATE_VARIABLE = "FLEET_UPDATE_SNAPSHOTS"
_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


def assert_matches_snapshot(name: str, text: str, *, directory: Path = SNAPSHOTS) -> None:
    """Fail unless ``text`` equals the reviewed snapshot ``name``.

    Raises
    ------
    ValueError
        If ``name`` is not lower-case words joined by hyphens.
    """
    if not _NAME.fullmatch(name):
        raise ValueError(f"snapshot names are lower-case words joined by hyphens: {name!r}")
    path = directory / f"{name}.txt"
    if os.environ.get(UPDATE_VARIABLE) == "1":
        directory.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        return
    if not path.is_file():
        pytest.fail(f"no snapshot {path.name}; run with {UPDATE_VARIABLE}=1 and review it")
    expected = path.read_text(encoding="utf-8")
    if text != expected:
        diff = difflib.unified_diff(
            expected.splitlines(keepends=True),
            text.splitlines(keepends=True),
            f"snapshots/{path.name}",
            "rendered",
        )
        pytest.fail(f"the report differs from its reviewed snapshot:\n{''.join(diff)}")
