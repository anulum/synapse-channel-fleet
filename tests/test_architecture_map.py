# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the module map follows the package
"""Hold ``docs/ARCHITECTURE.md`` to the modules the package actually has."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).parents[1]
ROW = re.compile(r"^\| `([a-z0-9_]+)` \| ", re.MULTILINE)


def _mapped() -> list[str]:
    return ROW.findall((ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8"))


def _modules() -> set[str]:
    package = ROOT / "src" / "synapse_fleet"
    return {path.stem for path in package.glob("*.py") if path.stem != "__init__"}


def test_every_module_is_mapped_exactly_once() -> None:
    mapped = _mapped()
    assert len(mapped) == len(set(mapped)), "a module is mapped twice"
    assert set(mapped) == _modules()


def test_the_overview_links_the_map_the_adr_and_the_threat_model() -> None:
    overview = (ROOT / "ARCHITECTURE.md").read_text(encoding="utf-8")
    for target in (
        "docs/ARCHITECTURE.md",
        "docs/adr/0001-repository-boundary.md",
        "docs/THREAT_MODEL.md",
    ):
        assert f"]({target})" in overview, target
        assert (ROOT / target).is_file(), target
