# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real two-hub, Fleet sync, and OTLP protobuf journey
"""Run the packaged binaries across every D3 federated-trace boundary."""

from __future__ import annotations

import subprocess  # nosec B404
from pathlib import Path

from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest

from otel_test_support import (
    FLEET_BIN,
    HUB_A,
    HUB_B,
    ROOT,
    capturing_collector,
    running_hub,
    seed_cross_hub_dependency,
    write_live_fleet_config,
)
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
        synced = subprocess.run(  # nosec B603
            [str(FLEET_BIN), "sync", "run", "--config", str(config), "--once"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert synced.returncode == 0, synced.stdout + synced.stderr

    receipt_path = tmp_path / "otel-receipt.json"
    with capturing_collector() as collector:
        exported = subprocess.run(  # nosec B603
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
            timeout=30,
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
    assert receipt.physical_host_separation_proven is False
    assert receipt.collector_visualisation_proven is False

    verified = subprocess.run(  # nosec B603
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
        timeout=20,
    )
    assert verified.returncode == 0, verified.stdout + verified.stderr
    assert "physical=false visualisation=false" in verified.stdout
