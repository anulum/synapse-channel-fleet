# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the Semgrep policy scans every production path and every rule has cases
"""Hold ``tools/run_semgrep.sh`` and ``tools/semgrep/fleet.yml`` to what they promise.

The policy run gives no finding, so a scan that silently drops a directory would
still pass. These tests pin the scanned paths and the rule-case pairing instead.
"""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "run_semgrep.sh"
POLICY = ROOT / "tools" / "semgrep" / "fleet.yml"
CASES = ROOT / "tests" / "semgrep" / "fleet.py"


def _command(prefix: str) -> list[str]:
    """Return the words of the script command that starts with ``prefix``, continuations joined."""
    text = SCRIPT.read_text(encoding="utf-8").replace("\\\n", " ")
    (line,) = [line for line in text.splitlines() if line.strip().startswith(prefix)]
    return shlex.split(line)


def test_the_cases_run_before_the_scan_and_the_scan_fails_on_any_finding() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert text.index("--test") < text.index(" scan ")
    assert _command('"$semgrep" --test')[-2:] == ["tools/semgrep/", "tests/semgrep/"]
    scan = _command('"$semgrep" scan')
    assert "--error" in scan
    assert "--metrics=off" in scan


def test_the_scan_covers_the_package_the_tools_and_the_demos() -> None:
    scan = _command('"$semgrep" scan')
    targets = scan[scan.index("tools/semgrep/") + 1 :]
    assert targets == ["src", "tools", "demos"]
    for target in targets:
        assert (ROOT / target).is_dir(), target


def test_every_rule_has_a_matching_and_an_ok_case() -> None:
    rules = [rule["id"] for rule in yaml.safe_load(POLICY.read_text(encoding="utf-8"))["rules"]]
    cases = CASES.read_text(encoding="utf-8")
    assert len(rules) == len(set(rules)) == 14
    for rule in rules:
        assert re.search(rf"# ruleid: {re.escape(rule)}\n", cases), rule
        assert re.search(rf"# ok: {re.escape(rule)}\n", cases), rule
