# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub federated OTel documentation contract
"""Pin operator phases, protocol custody, and honest claim limits."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_runbook_pins_export_offline_capture_and_clock_contract() -> None:
    """Keep the two-phase physical ceremony executable from the public guide."""
    runbook = (ROOT / "docs" / "cross-hub-otel-federated-trace.md").read_text(encoding="utf-8")
    prose = " ".join(runbook.split())
    installed_script = (
        "/opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/otel_federated_trace.sh"
    )

    assert f"bash {installed_script} export" in runbook
    assert f"bash {installed_script} offline" in runbook
    assert "\ndemos/cross-hub/otel_federated_trace.sh " not in runbook
    assert "--collector-endpoint http://127.0.0.1:4318" in runbook
    assert "--python-bin /opt/synapse-fleet/.venv/bin/python" in runbook
    assert "--clock-skew hub-a=+0.012" in runbook
    assert "--clock-skew hub-b=-0.004" in runbook
    assert "local clock minus reference clock" in prose
    assert "exact raw body of the accepted `POST /v1/traces` request" in prose
    assert "reconstructs Core's complete SDK-independent projection" in prose
    assert "--attribute-profile structural" in runbook
    assert "`structural` is the default" in prose
    assert "`diagnostic` explicitly opts in" in prose
    assert "Schema-one receipts created before schema two remain verifiable" in prose
    assert "enforces the receipt's attribute profile at the decoded protobuf boundary" in prose
    assert "Record its creation time, collector process identity" in prose
    assert "Transfer the raw request and export receipt" in prose


def test_runbook_keeps_secrets_authority_and_visual_claims_fail_closed() -> None:
    """Prevent a protocol replay from becoming a physical or visual claim."""
    runbook = (ROOT / "docs" / "cross-hub-otel-federated-trace.md").read_text(encoding="utf-8")
    prose = " ".join(runbook.split())

    assert "stable `(hub_id, local_seq)` identities" in prose
    assert "federation:<basis>" in runbook
    assert "physical_host_separation_proven=false" in runbook
    assert "collector_visualisation_proven=false" in runbook
    assert "Raw tokens, token files, collector headers" in prose
    assert "not a substitute for the raw `ExportTraceServiceRequest` bytes" in prose
    assert "sensitive_attributes_allowed=false" in runbook
    assert "**not** the final cross-hub physical or backend-view demonstration" in prose
    assert "Closing scenario (4) still requires one captured physical" in prose
    assert "implemented and locally replayed—not as physically demonstrated" in prose


def test_public_discovery_and_responsibility_split_remain_present() -> None:
    """Pin outward links and the non-monolithic implementation surfaces."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    readme_prose = " ".join(readme.split())
    changelog_prose = " ".join(changelog.split())

    assert "Cross-hub federated OpenTelemetry trace" in readme
    assert "docs/cross-hub-otel-federated-trace.md" in readme
    assert "Physical host separation and a Grafana/Jaeger view remain open" in readme_prose
    assert "bounded `structural` profile by default" in readme_prose
    assert "explicit `diagnostic` profile opts in" in readme_prose
    assert (
        "physical-host and Grafana/Jaeger-view evidence remain explicitly false" in changelog_prose
    )

    paths = (
        "src/synapse_fleet/federated_otel.py",
        "src/synapse_fleet/otel_capture.py",
        "src/synapse_fleet/otel_journal.py",
        "src/synapse_fleet/otel_privacy.py",
        "src/synapse_fleet/otel_receipt.py",
        "src/synapse_fleet/otel_receipt_io.py",
        "src/synapse_fleet/otel_cli.py",
        "demos/cross-hub/otel_federated_trace.sh",
        "demos/cross-hub/otel_federated_trace_common.sh",
        "demos/cross-hub/otel_federated_trace_validate.py",
    )
    for relative in paths:
        assert (ROOT / relative).is_file()
    assert (ROOT / "demos/cross-hub/otel_federated_trace.sh").stat().st_mode & 0o111
