# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual OTel operator refusal parity
"""Invoke the registered CLI for configuration, offline constraints and collector rejection."""

from __future__ import annotations

import threading
import time
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from cli_offline_runtime_support import output, prepare_root
from hang_guard import HANG_GUARD_SECONDS
from otel_test_support import HUB_A, sample_receipt, write_federated_state
from synapse_fleet.fleet_cli_parser import build_parser
from synapse_fleet.otel_cli import run_otel_command
from synapse_fleet.otel_receipt_io import write_export_receipt


@pytest.mark.parametrize(
    "endpoint",
    [
        "collector:4318",
        " http://collector",
        "http://user:PRIVATE_PASSWORD@collector",
        "http://collector?secret=PRIVATE_QUERY",
        "http://collector/#PRIVATE_FRAGMENT",
        "http://collector/v1/traces",
    ],
)
def test_registered_otel_refuses_invalid_collector_without_state(
    tmp_path: Path, endpoint: str
) -> None:
    """Reject malformed collector URLs before any journal or output receipt exists."""
    runtime = prepare_root(tmp_path / "collector-controls")
    target = runtime.root / "refused.json"
    try:
        result = runtime.invoke(
            [
                "otel",
                "export",
                "--state-dir",
                str(runtime.state),
                "--endpoint",
                endpoint,
                "--receipt",
                str(target),
                "--json",
            ],
            2,
        )
        assert output(result) == ""
        assert result["stderr"] == "error: invalid OTel export configuration\n"
        assert not target.exists() and not runtime.state.exists()
    finally:
        runtime.close()


@pytest.mark.parametrize(
    "extra",
    [("--timeout", "0"), ("--timeout", "nan"), ("--service-name", " "), ("--max-nodes", "-1")],
)
def test_registered_otel_refuses_invalid_bounds_without_state(
    tmp_path: Path, extra: tuple[str, str]
) -> None:
    """Return configuration refusal before reading a missing state or publishing output."""
    runtime = prepare_root(tmp_path / "bounds")
    target = runtime.root / "refused.json"
    try:
        result = runtime.invoke(
            [
                "otel",
                "export",
                "--state-dir",
                str(runtime.state),
                "--endpoint",
                "http://127.0.0.1:1",
                "--receipt",
                str(target),
                *extra,
                "--json",
            ],
            2,
        )
        assert output(result) == ""
        assert result["stderr"] == "error: invalid OTel export configuration\n"
        assert not target.exists() and not runtime.state.exists()
    finally:
        runtime.close()


@pytest.mark.parametrize("value", [10**400, True, False, None, "1"])
def test_public_otel_command_refuses_invalid_timeout_without_state(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], value: object
) -> None:
    """Reject invalid public caller timeouts before reading state or publishing output.

    Parameters
    ----------
    tmp_path : Path
        Owned absent state and receipt destinations.
    capsys : pytest.CaptureFixture[str]
        Actual public command output captured without replacing its exporter.
    value : object
        Oversized integer, boolean, missing or textual caller timeout.
    """
    state = tmp_path / "absent-state"
    target = tmp_path / "absent-receipt.json"
    args = build_parser().parse_args(
        [
            "otel",
            "export",
            "--state-dir",
            str(state),
            "--endpoint",
            "http://127.0.0.1:1",
            "--receipt",
            str(target),
        ]
    )
    args.timeout = value
    assert run_otel_command(args) == 2
    streams = capsys.readouterr()
    assert streams.out == "" and streams.err == "error: invalid OTel export configuration\n"
    assert not state.exists() and not target.exists()


def test_registered_otel_offline_verification_enforces_hubs_and_link(tmp_path: Path) -> None:
    """Refuse actual duplicate, incomplete and zero-link offline expectations."""
    runtime = prepare_root(tmp_path / "offline-controls")
    receipt = sample_receipt(runtime.state)
    target = write_export_receipt(runtime.root / "receipt.json", receipt)
    zero = write_export_receipt(
        runtime.root / "zero-links.json", replace(receipt, federation_link_count=0)
    )
    try:
        for extra, message in [
            (["--expect-hub", HUB_A], "exact expected set"),
            (["--expect-hub", HUB_A, "--expect-hub", HUB_A], "only once"),
        ]:
            result = runtime.invoke(
                ["otel", "verify", "--receipt", str(target), *extra, "--json"], 1
            )
            assert output(result) == "" and message in str(result["stderr"])
        result = runtime.invoke(
            ["otel", "verify", "--receipt", str(zero), "--require-federation-link", "--json"], 1
        )
        assert output(result) == "" and "no cross-hub" in str(result["stderr"])
        runtime.invoke(["otel", "verify", "--receipt", str(zero), "--json"], 0)
        assert len(runtime.calls) == 4
    finally:
        runtime.close()


def test_registered_otel_collector_refusal_hides_actual_sdk_reason(tmp_path: Path) -> None:
    """Retain no receipt or peer-controlled HTTP reason after a real SDK rejection."""
    requests: list[bytes] = []

    class Collector(BaseHTTPRequestHandler):
        """Reject the actual OTLP request with a private reason and body."""

        def do_POST(self) -> None:
            """Capture the full network request before rejecting its export."""
            size = int(self.headers.get("Content-Length", "0"))
            requests.append(self.rfile.read(size))
            body = b"PRIVATE_COLLECTOR_BODY"
            self.send_response(400, "PRIVATE_COLLECTOR_REASON")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            """Keep fixture HTTP logging outside the operator response stream."""

    runtime = prepare_root(tmp_path / "rejected-export")
    now = time.time()
    write_federated_state(runtime.state, written_at=now - 1, last_success_at=now - 2)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Collector)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    target = runtime.root / "refused.json"
    try:
        result = runtime.invoke(
            [
                "otel",
                "export",
                "--state-dir",
                str(runtime.state),
                "--endpoint",
                f"http://127.0.0.1:{server.server_port}",
                "--receipt",
                str(target),
                "--timeout",
                "1",
                "--json",
            ],
            1,
        )
        assert output(result) == "" and "could not be completed" in str(result["stderr"])
        assert len(requests) == 1 and requests[0] and not target.exists()
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=HANG_GUARD_SECONDS)
        assert not worker.is_alive()
        runtime.close()
