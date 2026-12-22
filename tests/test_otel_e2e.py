# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real two-hub, Fleet sync, and OTLP protobuf journey
"""Run the packaged binaries across every cross-hub federated-trace boundary."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest

import otel_test_support
from hang_guard import HANG_GUARD_SECONDS
from otel_test_support import (
    FLEET_BIN,
    HUB_A,
    HUB_B,
    ROOT,
    capturing_collector,
    run_synapse,
    running_hub,
    seed_cross_hub_dependency,
    write_live_fleet_config,
)
from synapse_fleet.otel_privacy import SENSITIVE_SPAN_ATTRIBUTES, OtelAttributeProfile
from synapse_fleet.otel_receipt_io import read_export_receipt


def test_packaged_two_hub_sync_exports_real_federated_otlp_and_receipt(tmp_path: Path) -> None:
    with running_hub(tmp_path, HUB_A) as hub_a, running_hub(tmp_path, HUB_B) as hub_b:
        seed_cross_hub_dependency(hub_a, hub_b)

        state_dir = tmp_path / "state"
        config = write_live_fleet_config(
            tmp_path,
            state_dir=state_dir,
            hubs=(hub_a, hub_b),
        )
        synced = subprocess.run(
            [str(FLEET_BIN), "sync", "run", "--config", str(config), "--once"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )
        assert synced.returncode == 0, synced.stdout + synced.stderr

    receipt_path = tmp_path / "otel-receipt.json"
    with capturing_collector() as collector:
        exported = subprocess.run(
            [
                str(FLEET_BIN),
                "otel",
                "export",
                "--state-dir",
                str(state_dir),
                "--endpoint",
                collector.base_url,
                "--receipt",
                str(receipt_path),
                "--require-federation-link",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )

    assert exported.returncode == 0, exported.stdout + exported.stderr
    assert set(collector.requests) == {"/v1/traces"}
    content_type, body = collector.requests["/v1/traces"]
    assert content_type == "application/x-protobuf"
    assert body

    request = ExportTraceServiceRequest()
    request.ParseFromString(body)
    spans = [
        span
        for resource in request.resource_spans
        for scope in resource.scope_spans
        for span in scope.spans
    ]
    assert {span.name for span in spans} >= {"producer", "consumer", "claim consumer"}
    assert all(
        SENSITIVE_SPAN_ATTRIBUTES.isdisjoint({attribute.key for attribute in span.attributes})
        for span in spans
    )
    consumer_claim = next(span for span in spans if span.name == "claim consumer")
    relations = {
        attribute.value.string_value
        for link in consumer_claim.links
        for attribute in link.attributes
        if attribute.key == "synapse.relation"
    }
    assert "federation:dependency" in relations

    receipt = read_export_receipt(receipt_path)
    assert tuple(hub.hub_id for hub in receipt.hubs) == (HUB_A, HUB_B)
    assert receipt.span_count == len(spans)
    assert receipt.federation_link_count >= 1
    assert receipt.attribute_profile is OtelAttributeProfile.STRUCTURAL
    assert receipt.physical_host_separation_proven is False
    assert receipt.collector_visualisation_proven is False

    verified = subprocess.run(
        [
            str(FLEET_BIN),
            "otel",
            "verify",
            "--receipt",
            str(receipt_path),
            "--expect-hub",
            HUB_A,
            "--expect-hub",
            HUB_B,
            "--require-federation-link",
        ],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert verified.returncode == 0, verified.stdout + verified.stderr
    assert "profile=structural" in verified.stdout
    assert "physical=false visualisation=false" in verified.stdout

    diagnostic_receipt_path = tmp_path / "otel-diagnostic-receipt.json"
    with capturing_collector() as diagnostic_collector:
        diagnostic_export = subprocess.run(
            [
                str(FLEET_BIN),
                "otel",
                "export",
                "--state-dir",
                str(state_dir),
                "--endpoint",
                diagnostic_collector.base_url,
                "--receipt",
                str(diagnostic_receipt_path),
                "--require-federation-link",
                "--attribute-profile",
                "diagnostic",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )

    assert diagnostic_export.returncode == 0, diagnostic_export.stdout + diagnostic_export.stderr
    diagnostic_request = ExportTraceServiceRequest.FromString(
        diagnostic_collector.requests["/v1/traces"][1]
    )
    diagnostic_spans = [
        span
        for resource in diagnostic_request.resource_spans
        for scope in resource.scope_spans
        for span in scope.spans
    ]
    diagnostic_claim = next(span for span in diagnostic_spans if span.name == "claim consumer")
    diagnostic_attributes = {
        attribute.key: attribute.value.string_value for attribute in diagnostic_claim.attributes
    }
    assert diagnostic_attributes["synapse.owner"] == "fleet-otel/agent-b"
    assert diagnostic_attributes["synapse.paths"] == "src/b.py"
    assert "synapse.text" not in diagnostic_attributes
    assert diagnostic_attributes["synapse.worktree"] == str(ROOT)
    assert (
        read_export_receipt(diagnostic_receipt_path).attribute_profile
        is OtelAttributeProfile.DIAGNOSTIC
    )


def test_running_hub_reports_early_exit_and_escalates_sigterm_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    invalid_dir = tmp_path / "invalid"
    invalid_dir.mkdir()
    with pytest.raises(AssertionError, match=r"hub hub-invalid did not become ready"):
        running_hub(
            invalid_dir,
            "hub-invalid",
            hub_arguments=("--unknown-hub-option",),
        ).__enter__()

    ignoring_dir = tmp_path / "ignoring"
    ignoring_dir.mkdir()
    ignoring_bin = ignoring_dir / "ignoring-synapse"
    ignoring_bin.write_text(
        f"#!{sys.executable}\n"
        "import signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "print('Synapse Hub running on wss://127.0.0.1:49151', flush=True)\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    ignoring_bin.chmod(0o700)
    monkeypatch.setattr(otel_test_support, "SYNAPSE_BIN", ignoring_bin)
    with running_hub(ignoring_dir, "hub-ignoring") as hub:
        spawned_pid = hub.pid
        assert hub.uri == "wss://localhost:49151"
    with pytest.raises(ProcessLookupError):
        os.kill(spawned_pid, 0)


def test_seed_cross_hub_dependency_fails_when_the_producer_project_conflicts(
    tmp_path: Path,
) -> None:
    with running_hub(tmp_path, HUB_A) as hub_a:
        declared = run_synapse(
            hub_a,
            "other-project/agent-a",
            "task",
            "declare",
            "producer",
            "--project",
            "other-project",
            "--title",
            "producer",
        )
        assert declared.returncode == 0, declared.stdout + declared.stderr
        with pytest.raises(AssertionError):
            seed_cross_hub_dependency(hub_a, hub_a)
