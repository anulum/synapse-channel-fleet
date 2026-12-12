# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — executable incident timeline tutorial
"""Run the documented program against the installed Fleet command."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

_PAGE = Path(__file__).resolve().parents[1] / "docs" / "tutorials" / "incident-timeline.md"


def test_incident_tutorial(tmp_path: Path) -> None:
    """Verify the published output, hidden evidence and the reader's follow-up exercise."""
    page = _PAGE.read_text(encoding="utf-8")
    _, example = page.split("```python\n")
    program, rest = example.split("\n```", 1)
    expected = rest.split("```text\n")[1].split("```", 1)[0]
    assert expected.splitlines() == [
        "missing [2, 4]",
        "UNKNOWN_INQUIRE None no recovery assessment for this task",
        "exhausted [2, 4]",
        "UNKNOWN_INQUIRE 1 budget remaining is 0",
    ]
    script = tmp_path / "timeline_demo.py"
    environment = os.environ.copy()
    environment["PATH"] = os.pathsep.join((str(Path(sys.executable).parent), environment["PATH"]))
    script.write_text(program, encoding="utf-8")
    for arguments, rows in (([], "[2, 4]"), (["1"], "[1, 2, 4]")):
        result = subprocess.run(
            [sys.executable, str(script), *arguments],
            cwd=tmp_path,
            env=environment,
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )
        assert result.stdout == expected.replace("[2, 4]", rows)
