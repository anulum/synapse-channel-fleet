# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — registered OTLP export and offline verification
"""Send actual journal projections over HTTP and verify their durable receipt on each OS."""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent

from cli_offline_runtime_support import document, output, prepare_root
from hang_guard import HANG_GUARD_SECONDS
from otel_test_support import HUB_A, HUB_B, write_federated_state
from synapse_fleet.journal_atomic import atomic_replace_bytes
from synapse_fleet.otel_receipt_io import read_export_receipt


def test_registered_otel_export_binds_collector_bytes_and_new_only_receipt(tmp_path: Path) -> None:
    """Export a real cross-hub graph, verify offline and refuse duplicate publication."""
    captured: list[tuple[str, str, bytes]] = []

    class Collector(BaseHTTPRequestHandler):
        """Accept and retain this test's actual OTLP HTTP requests."""

        def do_POST(self) -> None:
            """Read exact request bytes and acknowledge an ordinary successful push."""
            size = int(self.headers.get("Content-Length", "0"))
            captured.append(
                (self.path, self.headers.get("Content-Type", ""), self.rfile.read(size))
            )
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            """Keep owned test HTTP logging out of the CLI evidence stream."""

    runtime = prepare_root(tmp_path / "otel-export")
    server = ThreadingHTTPServer(("127.0.0.1", 0), Collector)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        now = time.time()
        write_federated_state(runtime.state, written_at=now - 1, last_success_at=now - 2)
        endpoint = f"http://127.0.0.1:{server.server_port}"
        target = runtime.root / "export-receipt.json"
        args = [
            "otel",
            "export",
            "--state-dir",
            str(runtime.state),
            "--endpoint",
            endpoint,
            "--receipt",
            str(target),
            "--require-federation-link",
            "--json",
        ]
        published = document(runtime.invoke(args, 0))
        receipt = read_export_receipt(target)
        assert receipt.to_dict() == published
        assert receipt.span_count == 9 and receipt.trace_count == 2
        assert receipt.federation_link_count == 1
        assert (
            not receipt.physical_host_separation_proven
            and not receipt.collector_visualisation_proven
        )
        assert len(captured) == 1 and captured[0][0] == "/v1/traces"
        assert captured[0][2] and captured[0][1] == "application/x-protobuf"
        decoded = ExportTraceServiceRequest()
        decoded.ParseFromString(captured[0][2])
        spans = [
            span
            for resource in decoded.resource_spans
            for scope in resource.scope_spans
            for span in scope.spans
        ]
        assert len(spans) == receipt.span_count
        assert len({span.trace_id for span in spans}) == receipt.trace_count
        assert sum(len(span.links) for span in spans) == receipt.federation_link_count
        assert b"agent-a" not in captured[0][2] and b"agent-b" not in captured[0][2]
        verify = [
            "otel",
            "verify",
            "--receipt",
            str(target),
            "--require-federation-link",
            "--expect-hub",
            HUB_A,
            "--expect-hub",
            HUB_B,
        ]
        assert document(runtime.invoke([*verify, "--json"], 0)) == published
        assert "physical=false visualisation=false" in output(runtime.invoke(verify, 0))
        original = target.read_bytes()
        collision = runtime.invoke(args, 1)
        assert output(collision) == "" and "already exists" in str(collision["stderr"])
        assert target.read_bytes() == original and len(captured) == 1
        invalid = runtime.root / "invalid-receipt.json"
        atomic_replace_bytes(invalid, b'{"PRIVATE_RECEIPT_TEXT":', label="invalid test receipt")
        refused = runtime.invoke(["otel", "verify", "--receipt", str(invalid), "--json"], 1)
        assert output(refused) == ""
        assert refused["stderr"] == "error: OTel receipt verification failed\n"
        rejected_target = runtime.root / "invalid-export.json"
        invalid_args = args[:]
        invalid_args[invalid_args.index("--receipt") + 1] = str(rejected_target)
        invalid_args[invalid_args.index("--endpoint") + 1] = "http://127.0.0.1:PRIVATE_PORT_TEXT"
        refused = runtime.invoke(invalid_args, 2)
        assert output(refused) == ""
        assert refused["stderr"] == "error: invalid OTel export configuration\n"
        assert not rejected_target.exists() and target.read_bytes() == original
        assert len(captured) == 1 and len(runtime.calls) == 6
        human_target = runtime.root / "human-export-receipt.json"
        human_args = args[:-1]
        human_args[human_args.index("--receipt") + 1] = str(human_target)
        human = runtime.invoke(human_args, 0)
        human_receipt = read_export_receipt(human_target)
        assert human_receipt.span_count == 9 and human_receipt.federation_link_count == 1
        assert "9 spans / 2 traces / 1 federation links" in output(human)
        assert "profile=structural" in output(human) and str(human_target) in output(human)
        assert len(captured) == 2 and len(runtime.calls) == 7
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=HANG_GUARD_SECONDS)
        assert not worker.is_alive()
        runtime.close()


@pytest.mark.parametrize("fault", ["cursor", "receipt-race"])
def test_registered_otel_export_preserves_refused_input_then_recovers(
    tmp_path: Path, fault: str
) -> None:
    """Preserve corrupt journals and an actual competing receipt before explicit recovery.

    Parameters
    ----------
    tmp_path : Path
        Isolated journal, collector and publication namespace.
    fault : str
        Corrupt cursor or real file creation while the collector accepts the batch.
    """
    runtime = prepare_root(tmp_path / ("otel-refusal-" + fault))
    target = runtime.root / "export-receipt.json"
    competing_bytes = b"owned concurrent writer receipt"
    captured: list[bytes] = []

    class Collector(BaseHTTPRequestHandler):
        """Accept real OTLP bytes while another owned thread may occupy the target."""

        def do_POST(self) -> None:
            """Retain the accepted payload and perform the real competing file birth."""
            size = int(self.headers.get("Content-Length", "0"))
            captured.append(self.rfile.read(size))
            atomic_replace_bytes(
                runtime.root / f"collector-request-{len(captured)}.pb",
                captured[-1],
                label="owned collector request",
            )
            if fault == "receipt-race" and len(captured) == 1:
                assert not target.exists()
                atomic_replace_bytes(target, competing_bytes, label="owned competing receipt")
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            """Keep HTTP diagnostics separate from original operator command outputs."""

    server = ThreadingHTTPServer(("127.0.0.1", 0), Collector)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        now = time.time()
        write_federated_state(runtime.state, written_at=now - 1, last_success_at=now - 2)
        cursor = runtime.state / "cursor" / (HUB_A + ".cursor")
        original_cursor = cursor.read_bytes()
        args = [
            "otel",
            "export",
            "--state-dir",
            str(runtime.state),
            "--endpoint",
            f"http://127.0.0.1:{server.server_port}",
            "--receipt",
            str(target),
            "--require-federation-link",
            "--json",
        ]
        try:
            if fault == "cursor":
                atomic_replace_bytes(cursor, b"PRIVATE_CURSOR_TEXT", label="owned corrupt cursor")
            refused = runtime.invoke(args, 1)
            assert output(refused) == ""
            if fault == "cursor":
                assert str(refused["stderr"]).splitlines() == [
                    "error: federated OTel evidence is invalid or unavailable"
                ]
                assert cursor.read_bytes() == b"PRIVATE_CURSOR_TEXT"
                assert not target.exists() and not captured
            else:
                assert str(refused["stderr"]).splitlines() == [
                    "error: receipt target already exists"
                ]
                assert target.read_bytes() == competing_bytes and len(captured) == 1
                retained = runtime.root / "preserved-competing-receipt.bin"
                target.rename(retained)
                assert retained.read_bytes() == competing_bytes
        finally:
            if fault == "cursor":
                atomic_replace_bytes(cursor, original_cursor, label="exact owned cursor restore")
        assert cursor.read_bytes() == original_cursor
        published = document(runtime.invoke(args, 0))
        receipt = read_export_receipt(target)
        assert receipt.to_dict() == published and receipt.span_count == 9
        assert len(captured) == (1 if fault == "cursor" else 2)
        assert len(runtime.calls) == 2
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=HANG_GUARD_SECONDS)
        assert not worker.is_alive()
        runtime.close()


def test_registered_otel_export_refuses_missing_edge_before_http_then_exports(
    tmp_path: Path,
) -> None:
    """Two independent real hub logs require an explicit export without the link gate."""
    captured: list[bytes] = []

    class Collector(BaseHTTPRequestHandler):
        """Record actual requests to this case's exclusively owned collector."""

        def do_POST(self) -> None:
            """Retain the incoming protobuf and acknowledge successful export."""
            size = int(self.headers.get("Content-Length", "0"))
            captured.append(self.rfile.read(size))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            """Keep server logging separate from the original CLI process outputs."""

    runtime = prepare_root(tmp_path / "otel-no-edge")
    server = ThreadingHTTPServer(("127.0.0.1", 0), Collector)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        now = time.time()
        logs = {
            hub: (
                StoredEvent(
                    1,
                    now - 3,
                    EventKind.CLAIM,
                    {"task_id": f"independent-{hub}", "status": "claimed"},
                ),
            )
            for hub in (HUB_A, HUB_B)
        }
        write_federated_state(runtime.state, logs=logs, written_at=now - 1, last_success_at=now - 2)
        before = {
            path.relative_to(runtime.state): path.read_bytes()
            for path in runtime.state.rglob("*")
            if path.is_file()
        }
        target = runtime.root / "independent-receipt.json"
        args = [
            "otel",
            "export",
            "--state-dir",
            str(runtime.state),
            "--endpoint",
            f"http://127.0.0.1:{server.server_port}",
            "--receipt",
            str(target),
            "--json",
        ]
        refused = runtime.invoke([*args, "--require-federation-link"], 1)
        assert output(refused) == ""
        assert str(refused["stderr"]).splitlines() == [
            "error: no recorded cross-hub edge became an OTel span link"
        ]
        assert not target.exists() and not captured
        assert all((runtime.state / path).read_bytes() == raw for path, raw in before.items())
        published = document(runtime.invoke(args, 0))
        receipt = read_export_receipt(target)
        assert receipt.to_dict() == published
        assert receipt.span_count > 0 and receipt.trace_count == 2
        assert receipt.federation_link_count == 0 and len(captured) == 1
        decoded = ExportTraceServiceRequest()
        decoded.ParseFromString(captured[0])
        spans = [
            span
            for resource in decoded.resource_spans
            for scope in resource.scope_spans
            for span in scope.spans
        ]
        assert len(spans) == receipt.span_count and all(not span.links for span in spans)
        assert all((runtime.state / path).read_bytes() == raw for path, raw in before.items())
        assert len(runtime.calls) == 2
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=HANG_GUARD_SECONDS)
        assert not worker.is_alive()
        runtime.close()
