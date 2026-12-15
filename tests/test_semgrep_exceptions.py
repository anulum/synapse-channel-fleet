# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the owner's Semgrep dependency exception stays exact, bounded and short-lived
"""Hold ``.github/requirements/semgrep-exceptions.toml`` to what the owner granted.

The exception covers the advisories of Semgrep's own pinned dependencies, for 30
days. These tests fail when it expires, when an entry no longer matches a
version the lock pins, or when the audit in ``security-audit.yml`` ignores any other id.
"""

from __future__ import annotations

import datetime as dt
import re
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REGISTER = ROOT / ".github" / "requirements" / "semgrep-exceptions.toml"
LOCK = ROOT / ".github" / "requirements" / "requirements-semgrep.txt"
SECURITY = ROOT / ".github" / "workflows" / "security-audit.yml"
MAX_DAYS = 30


def _register() -> dict[str, Any]:
    register: dict[str, Any] = tomllib.loads(REGISTER.read_text(encoding="utf-8"))
    return register


def test_the_exception_is_at_most_thirty_days_and_has_not_expired() -> None:
    register = _register()
    opened = dt.date.fromisoformat(register["opened"])
    expires = dt.date.fromisoformat(register["expires"])
    assert 0 < (expires - opened).days <= MAX_DAYS
    assert dt.datetime.now(dt.UTC).date() <= expires, (
        "the Semgrep dependency exception has expired: re-review it with the owner"
    )


def test_every_entry_names_a_version_the_lock_still_pins() -> None:
    lock = LOCK.read_text(encoding="utf-8")
    advisories = _register()["advisories"]
    assert len({entry["id"] for entry in advisories}) == len(advisories) == 6
    for entry in advisories:
        assert re.fullmatch(r"GHSA(-[23456789cfghjmpqrvwx]{4}){3}", entry["id"]), entry
        assert re.fullmatch(r"CVE-\d{4}-\d{4,}", entry["alias"]), entry
        pin = f"\n{entry['package']}=={entry['version']} \\\n"
        assert pin in lock, f"{entry['id']}: the lock no longer pins {pin.strip()}; drop the entry"


def test_the_audit_ignores_exactly_the_registered_ids() -> None:
    workflow = SECURITY.read_text(encoding="utf-8")
    step = workflow[workflow.index("Locked Semgrep dependency audit") :]
    step = step[: step.index("\n      - ")]
    assert "--vulnerability-service osv" in step
    assert "-r .github/requirements/requirements-semgrep.txt" in step
    ignored = re.findall(r"--ignore-vuln (\S+)", step)
    assert sorted(ignored) == sorted(entry["id"] for entry in _register()["advisories"])
    assert workflow.count("--ignore-vuln") == len(ignored)
