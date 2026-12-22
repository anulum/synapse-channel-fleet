# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the Semgrep lock carries the repaired versions and no exception
"""Hold the Semgrep lock to ``semgrep-overrides.in`` and every audit to no exception.

Semgrep pins two packages at versions with published advisories. The lock raises
both, and Semgrep's metadata refuses the raised versions, so only an install
without dependency resolution installs what the lock names.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIREMENTS = ROOT / ".github" / "requirements"
WORKFLOWS = ROOT / ".github" / "workflows"


def test_the_lock_pins_every_override_exactly_once() -> None:
    lock = (REQUIREMENTS / "requirements-semgrep.txt").read_text(encoding="utf-8")
    overrides = [
        line.split("==")
        for line in (REQUIREMENTS / "semgrep-overrides.in").read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    ]
    assert overrides
    for name, version in overrides:
        assert re.findall(rf"^{re.escape(name)}==(\S+)", lock, re.MULTILINE) == [version]


def test_every_install_of_the_lock_leaves_semgrep_s_metadata_out() -> None:
    lock = "-r .github/requirements/requirements-semgrep.txt"
    installs = [
        line.strip()
        for path in sorted(WORKFLOWS.glob("*.yml"))
        for line in path.read_text(encoding="utf-8").splitlines()
        if lock in line and "--require-hashes" in line
    ]
    assert installs == [f"--no-deps --require-hashes {lock}; then"]


def test_no_audit_ignores_an_advisory() -> None:
    for path in sorted(WORKFLOWS.glob("*.yml")):
        assert "--ignore-vuln" not in path.read_text(encoding="utf-8"), path.name
    audit = (WORKFLOWS / "security-audit.yml").read_text(encoding="utf-8")
    step = audit[audit.index("Locked Semgrep dependency audit") :]
    step = step[: step.index("\n      - ")]
    assert "-r .github/requirements/requirements-semgrep.txt" in step
