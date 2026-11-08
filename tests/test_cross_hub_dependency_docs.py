# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub dependency-unblock documentation contract
"""Pin discoverability, operator phases, custody, and honest claim limits."""

from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]


def test_runbook_pins_three_phases_clock_custody_and_no_auto_grant() -> None:
    """Keep the public ceremony executable without widening its claim."""
    runbook = (_ROOT / "docs" / "cross-hub-dependency-unblock.md").read_text(encoding="utf-8")
    prose = " ".join(runbook.split())
    installed_script = (
        "/opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/dependency_unblock.sh"
    )

    for phase in ("producer", "consumer", "offline"):
        assert f"bash {installed_script} {phase}" in runbook
    assert "\ndemos/cross-hub/dependency_unblock.sh " not in runbook
    assert "--clock-skew hub-b=0" in runbook
    assert '"hub-a=${HUB_B_MINUS_HUB_A_SECONDS}"' in runbook
    assert "exactly the two named hubs' clock measurements" in prose
    assert "Do not copy only the main file of a live SQLite WAL database" in prose
    assert "source.backup(target)" in runbook
    assert "Do not use production journals" in prose
    assert "Raw `--token` values are refused" in prose
    assert "synapse-channel==0.99.46" in runbook
    assert "historical implementation evidence" in prose
    assert "never appears in argv" in prose
    assert "remote release automatically granted work" in prose
    assert "not a distributed scheduler or a consensus system" in prose
    assert "output path already exists or becomes occupied" in prose


def test_public_surfaces_keep_physical_evidence_open_and_link_the_script() -> None:
    """Prevent a local subprocess replay from becoming a physical-host claim."""
    runbook = (_ROOT / "docs" / "cross-hub-dependency-unblock.md").read_text(encoding="utf-8")
    prose = " ".join(runbook.split())
    readme = (_ROOT / "README.md").read_text(encoding="utf-8")
    changelog = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    readme_prose = " ".join(readme.split())
    changelog_prose = " ".join(changelog.split())
    script = _ROOT / "demos" / "cross-hub" / "dependency_unblock.sh"
    evidence_io = _ROOT / "demos" / "cross-hub" / "dependency_evidence_io.py"
    validator = _ROOT / "demos" / "cross-hub" / "dependency_unblock_validate.py"

    assert "not** the final cross-hub marketing evidence" in runbook
    assert "Closing scenario (1) still requires one captured physical" in runbook
    assert "implemented and locally replayed—not as physically demonstrated" in prose
    assert "Cross-hub dependency unblock" in readme
    assert "docs/cross-hub-dependency-unblock.md" in readme
    assert "still-open physical-machine capture" in readme_prose
    assert "final separate-host to offline-laptop capture remains explicit" in changelog_prose
    assert script.is_file()
    assert script.stat().st_mode & 0o111
    assert evidence_io.is_file()
    assert validator.is_file()
