# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub audit-equality documentation contract
"""Pin the public ceremony, trust boundary, and honest evidence status."""

from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]


def test_cross_hub_runbook_pins_all_three_phases_and_security_boundaries() -> None:
    runbook = (_ROOT / "docs" / "cross-hub-demo-evidence.md").read_text(encoding="utf-8")
    prose = " ".join(runbook.split())
    installed_script = (
        "/opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/audit_equality.sh"
    )

    for phase in ("source", "mirror", "offline"):
        assert f"bash {installed_script} {phase}" in runbook
    assert "\ndemos/cross-hub/audit_equality.sh " not in runbook
    assert "--db-key-file" in runbook
    assert "--source-key" in runbook
    assert "Private keys never leave their host" in prose
    assert "source and mirror keys were distinct" in prose
    assert "standard Core receipt signature covers the Merkle commitment" in prose
    assert "verifies its signature against the explicit source public key" in prose
    assert "not** the final cross-hub marketing evidence" in prose
    assert "source-host → separate mirror-host → offline-laptop run is still required" in prose
    assert (_ROOT / "demos" / "cross-hub" / "audit_equality.sh").is_file()


def test_public_entry_points_and_recovery_docs_link_the_same_contract() -> None:
    readme = (_ROOT / "README.md").read_text(encoding="utf-8")
    recovery = (_ROOT / "docs" / "journal-recovery.md").read_text(encoding="utf-8")
    changelog = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")

    for command in ("journal source-merkle", "journal merkle", "journal audit-equality"):
        assert command in readme
        assert command in recovery
    assert "Cross-hub signed audit equality" in readme
    assert "cross-hub-demo-evidence.md" in recovery
    assert "offline-laptop evidence capture remains explicit" in changelog
