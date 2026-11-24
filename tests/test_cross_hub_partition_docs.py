# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub partition-drill documentation contract
"""Pin operator phases, secret boundaries, and honest evidence status."""

from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]


def test_runbook_pins_all_phases_link_control_and_clock_contract() -> None:
    """Keep the physical ceremony executable without hidden automation."""
    runbook = (_ROOT / "docs" / "cross-hub-partition-drill.md").read_text(encoding="utf-8")
    prose = " ".join(runbook.split())
    installed_script = (
        "/opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/partition_drill.sh"
    )

    for phase in ("baseline", "peer-release", "partition", "heal", "offline"):
        assert f"bash {installed_script} {phase}" in runbook
    assert "\ndemos/cross-hub/partition_drill.sh " not in runbook
    assert "--multihub-watch hub-b=ws://127.0.0.1:9888" in runbook
    assert "--peer-uri ws://127.0.0.1:8876" in runbook
    assert "operator drops and restores the tunnel outside the demo script" in prose
    assert "local clock minus reference clock" in prose
    assert "--clock-skew hub-a=+0.012" in runbook
    assert "--clock-skew hub-b=-0.004" in runbook
    assert "Record SHA-256 hashes before and after transfer" in prose
    assert "current product Core `0.99.64`" in runbook
    assert "historical implementation evidence only" in prose


def test_runbook_keeps_authority_secrets_and_claims_fail_closed() -> None:
    """Prevent an advisory or local replay from widening the product claim."""
    runbook = (_ROOT / "docs" / "cross-hub-partition-drill.md").read_text(encoding="utf-8")
    prose = " ".join(runbook.split())

    assert "new contest created after disconnection" in prose
    assert "observed view remains advisory and grants no authority" in prose
    assert "physical_host_separation_proven=false" in prose
    assert "Do not move that secret into argv" in prose
    assert "Raw `--token`, `--edge-token`, and `--peer-token` values are refused" in prose
    assert "never executes an operator-supplied drop or heal command" in prose
    assert "not** the final cross-hub physical demonstration" in runbook
    assert "Closing scenario (2) still requires a captured" in prose
    assert "implemented and locally replayed—not as physically demonstrated" in prose


def test_public_discovery_and_responsibility_split_remain_present() -> None:
    """Pin outward links and the non-monolithic implementation surfaces."""
    readme = (_ROOT / "README.md").read_text(encoding="utf-8")
    changelog = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    readme_prose = " ".join(readme.split())
    changelog_prose = " ".join(changelog.split())

    assert "Cross-hub fail-closed partition drill" in readme
    assert "docs/cross-hub-partition-drill.md" in readme
    assert "physical hub-B to hub-A to offline-laptop capture remains open" in readme_prose
    assert "final separate-host and offline-laptop capture remains explicit" in changelog_prose

    paths = (
        "demos/cross-hub/partition_drill.sh",
        "demos/cross-hub/partition_drill_common.sh",
        "demos/cross-hub/partition_drill_io.py",
        "demos/cross-hub/partition_drill_contract.py",
        "demos/cross-hub/partition_drill_phases.py",
        "demos/cross-hub/partition_drill_offline.py",
        "demos/cross-hub/partition_drill_validate.py",
    )
    for relative in paths:
        assert (_ROOT / relative).is_file()
    assert (_ROOT / paths[0]).stat().st_mode & 0o111
