# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the doctor reads a real hub's cross-hub forward backlog
"""End to end: a real Core hub holds a forward, the doctor shows it.

A seat on the hub sends a chat to a seat on a peer hub that is down. The hub
keeps the forward in its durable outbox and reports it on ``/health``. The
doctor reads it through the configured health probe. The first tests serve the
hub in process; the last one runs the packaged hub with TLS, a metrics token
file and a serving policy, and drives the ``doctor --config`` command.
"""

import asyncio
import json
import math
import secrets
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import cast

import pytest
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.message_forward_transport import MessageForwardPeer
from synapse_channel.core.multihub_transport import network_fetcher
from synapse_channel.core.protocol import MessageType
from websockets.asyncio.client import ClientConnection, connect

from hang_guard import HANG_GUARD_SECONDS
from otel_test_support import LiveHub, running_hub, write_live_fleet_config
from runtime_type_support import raises_for_invalid_argument
from synapse_fleet import cli
from synapse_fleet.doctor import DoctorReport, diagnose
from synapse_fleet.fleet_config import HealthProbeConfig, load_fleet_config, parse_fleet_config
from synapse_fleet.forward_backlog import forward_backlog_prober
from synapse_fleet.forward_backlog_probes import configured_backlog_probers
from synapse_fleet.pinned_transport import pinned_ssl_context
from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.token_source import TokenFileSource

METRICS_TOKEN = secrets.token_urlsafe(16)


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return cast(int, probe.getsockname()[1])


async def _await_listening(port: int) -> None:
    deadline = asyncio.get_running_loop().time() + HANG_GUARD_SECONDS
    while asyncio.get_running_loop().time() < deadline:
        try:
            _reader, writer = await asyncio.open_connection("127.0.0.1", port)
        except OSError:
            await asyncio.sleep(0.01)
            continue
        writer.close()
        await writer.wait_closed()
        return
    raise TimeoutError(f"nothing listening on {port}")


def _token_file(tmp_path: Path) -> Path:
    path = tmp_path / "metrics.token"
    path.write_text(METRICS_TOKEN + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


async def _read_until(websocket: ClientConnection, message_type: str) -> dict[str, object]:
    for _ in range(50):
        frame = cast(
            dict[str, object],
            json.loads(await asyncio.wait_for(websocket.recv(), timeout=HANG_GUARD_SECONDS)),
        )
        if frame.get("type") == message_type:
            return frame
    raise AssertionError(f"no {message_type} frame")


async def _forward_to_a_down_peer(
    uri: str, *, ssl_context: ssl.SSLContext | None = None
) -> dict[str, object]:
    """Send one chat to PROJ/bob@laptop and return its delivery receipt."""
    async with connect(uri, ssl=ssl_context) as websocket:
        try:
            await _read_until(websocket, MessageType.WELCOME)
            await websocket.send(
                json.dumps(
                    {
                        "sender": "PROJ/alice",
                        "type": MessageType.HEARTBEAT,
                        "target": "System",
                        "payload": "online",
                        "protocol_version": 3,
                    }
                )
            )
            await websocket.send(
                json.dumps(
                    {
                        "sender": "PROJ/alice",
                        "type": MessageType.CHAT,
                        "target": "PROJ/bob@laptop",
                        "payload": "hi",
                        "receipt_requested": True,
                    }
                )
            )
            return await _read_until(websocket, MessageType.DELIVERY_RECEIPT)
        finally:
            try:
                await websocket.close()
            finally:
                websocket.transport.close()


def _hub(*, enable_metrics: bool) -> SynapseHub:
    return SynapseHub(
        hub_id="workstation",
        message_peers={"laptop": MessageForwardPeer(uri=f"ws://127.0.0.1:{_free_port()}")},
        enable_metrics=enable_metrics,
        metrics_token=METRICS_TOKEN,
    )


async def _diagnose_served(
    tmp_path: Path, hub: SynapseHub, *, max_forward_backlog_age: float
) -> tuple[dict[str, object], DoctorReport]:
    port = _free_port()
    serve_task = asyncio.create_task(hub.serve("127.0.0.1", port))
    try:
        await _await_listening(port)
        uri = f"ws://127.0.0.1:{port}"
        receipt = await _forward_to_a_down_peer(uri)
        report = await diagnose(
            local_id="fleet-a",
            links=[PeerLink(peer_id="workstation", uri=uri)],
            state_dir=tmp_path / "state",
            fetcher_factory=lambda link: network_fetcher(link.uri, local_id="fleet-a"),
            backlog_probers={
                "workstation": forward_backlog_prober(
                    uri,
                    token_source=TokenFileSource(path=_token_file(tmp_path), peer_id="workstation"),
                    ssl_context=None,
                )
            },
            max_forward_backlog_age=max_forward_backlog_age,
        )
    finally:
        serve_task.cancel()
        await asyncio.gather(serve_task, return_exceptions=True)
    return receipt, report


async def test_the_doctor_reports_and_warns_on_a_real_forward_backlog(tmp_path: Path) -> None:
    receipt, report = await _diagnose_served(
        tmp_path, _hub(enable_metrics=True), max_forward_backlog_age=0.0
    )
    assert receipt["forward_state"] == "pending"
    peer = report.peers[0]
    assert peer.forward_backlog_state == "reported"
    assert peer.forward_backlog is not None
    assert [(item.peer_hub, item.pending) for item in peer.forward_backlog] == [("laptop", 1)]
    assert any(w.startswith("forward backlog to laptop: 1 pending") for w in peer.warnings)
    assert not report.healthy
    rendered = cast(list[dict[str, object]], report.to_dict()["peers"])[0]
    assert rendered["forward_backlog_state"] == "reported"
    backlog = cast(dict[str, dict[str, object]], rendered["forward_backlog"])
    assert backlog["laptop"]["pending"] == 1


async def test_a_young_backlog_is_reported_without_a_warning(tmp_path: Path) -> None:
    _receipt, report = await _diagnose_served(
        tmp_path, _hub(enable_metrics=True), max_forward_backlog_age=3600.0
    )
    peer = report.peers[0]
    assert peer.forward_backlog_state == "reported"
    assert not any("forward backlog" in warning for warning in peer.warnings)


async def test_a_hub_without_metrics_fails_the_probe_with_a_warning(tmp_path: Path) -> None:
    """Report a fixed backlog warning when the real hub disables metrics."""
    _receipt, report = await _diagnose_served(
        tmp_path, _hub(enable_metrics=False), max_forward_backlog_age=0.0
    )
    peer = report.peers[0]
    assert peer.forward_backlog_state == "failed"
    assert peer.forward_backlog is None
    assert "forward backlog unavailable" in (peer.warnings)
    assert cast(list[dict[str, object]], report.to_dict()["peers"])[0]["forward_backlog"] is None


async def test_a_hub_older_than_the_backlog_field_is_named(tmp_path: Path) -> None:
    """A stand-in endpoint answers with the Core 0.99.29 health document shape."""
    document = json.dumps({"status": "ok", "version": "0.99.29", "hub_id": "old"}).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", str(len(document)))
            self.end_headers()
            self.wfile.write(document)

        def log_message(self, _format: str, *_args: object) -> None:
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    uri = f"ws://127.0.0.1:{server.server_address[1]}"
    try:
        report = await diagnose(
            local_id="fleet-a",
            links=[PeerLink(peer_id="old", uri=uri)],
            state_dir=tmp_path / "state",
            fetcher_factory=lambda link: network_fetcher(
                link.uri, local_id="fleet-a", timeout=HANG_GUARD_SECONDS
            ),
            backlog_probers={
                "old": forward_backlog_prober(uri, token_source=None, ssl_context=None)
            },
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=HANG_GUARD_SECONDS)
    peer = report.peers[0]
    assert peer.forward_backlog_state == "not-reported"
    assert "forward backlog not reported: peer Core predates 0.99.30" in peer.warnings


@pytest.mark.parametrize("age", [True, -1.0, math.nan, math.inf, "300"])
async def test_an_unusable_backlog_age_limit_is_refused(tmp_path: Path, age: object) -> None:
    with raises_for_invalid_argument(
        ValueError, match="forward backlog age", untyped=not isinstance(age, (int, float))
    ):
        await diagnose(
            local_id="fleet-a",
            links=[],
            state_dir=tmp_path / "state",
            fetcher_factory=lambda link: network_fetcher(link.uri, local_id="fleet-a"),
            max_forward_backlog_age=cast(float, age),
        )


def _seat_context(hub: LiveHub) -> ssl.SSLContext:
    context = pinned_ssl_context(hub.ca_certificate)
    context.load_cert_chain(str(hub.client_certificate), str(hub.client_key))
    return context


def test_doctor_config_probes_a_packaged_tls_hub_through_its_pin(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    hub_id = "hub-fwd"
    token = _token_file(tmp_path)
    state_dir = tmp_path / "fleet-state"
    hub_arguments = (
        "--metrics",
        "--metrics-token-file",
        str(token),
        "--message-peer",
        f"laptop=ws://127.0.0.1:{_free_port()}",
    )
    with running_hub(tmp_path, hub_id, hub_arguments=hub_arguments) as hub:
        receipt = asyncio.run(_forward_to_a_down_peer(hub.uri, ssl_context=_seat_context(hub)))
        config_path = write_live_fleet_config(tmp_path, state_dir=state_dir, hubs=(hub,))
        document = json.loads(config_path.read_text(encoding="utf-8"))
        document["peers"][0]["health"] = {"token_file": str(token)}
        config_path.write_text(json.dumps(document), encoding="utf-8")
        assert load_fleet_config(config_path).peers[0].health == HealthProbeConfig(token)
        arguments = [
            "doctor",
            "--config",
            str(config_path),
            "--state-dir",
            str(state_dir),
            "--local-id",
            "fleet-otel-e2e",
            "--peer",
            f"{hub_id}={hub.uri}",
            "--max-forward-backlog-age",
            "0",
        ]
        json_code = cli.main([*arguments, "--json"])
        json_output = capsys.readouterr().out
        text_code = cli.main(arguments)
        text_output = capsys.readouterr().out
    assert receipt["forward_state"] == "pending"
    peer = json.loads(json_output)["peers"][0]
    assert peer["reachable"] is True, peer["error"]
    assert not any("tls probe failed" in warning for warning in peer["warnings"])
    assert peer["forward_backlog_state"] == "reported"
    assert peer["forward_backlog"]["laptop"]["pending"] == 1
    assert json_code == text_code == 1
    assert "    forward backlog: laptop=1 (oldest " in text_output
    assert "! forward backlog to laptop: 1 pending" in text_output


def test_doctor_config_refuses_an_unsafe_health_token_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    token = _token_file(tmp_path)
    token.chmod(0o644)
    state_dir = tmp_path / "fleet-state"
    config_path = tmp_path / "fleet.json"
    config_path.write_text(
        json.dumps(
            {
                "version": 2,
                "local_id": "fleet-a",
                "state_dir": str(state_dir),
                "licence_file": str(tmp_path / "licence.json"),
                "licence_trust_store": str(tmp_path / "trust.json"),
                "scheduler": {
                    "max_concurrency": 1,
                    "max_pages": 1,
                    "max_events": 1,
                    "max_peer_seconds": 1,
                },
                "peers": [
                    {
                        "id": "hub-a",
                        "uri": "ws://127.0.0.1:1",
                        "interval": 1,
                        "limit": 1,
                        "health": {"token_file": str(token)},
                    },
                    {"id": "hub-b", "uri": "ws://127.0.0.1:2", "interval": 1, "limit": 1},
                ],
            }
        ),
        encoding="utf-8",
    )
    code = cli.main(
        [
            "doctor",
            "--config",
            str(config_path),
            "--state-dir",
            str(state_dir),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-a=ws://127.0.0.1:1",
        ]
    )
    assert code == 2
    assert "must use mode 0400 or 0600" in capsys.readouterr().err


async def test_a_configured_peer_without_trust_or_token_is_probed_openly(tmp_path: Path) -> None:
    hub = SynapseHub(hub_id="workstation", enable_metrics=True)
    port = _free_port()
    serve_task = asyncio.create_task(hub.serve("127.0.0.1", port))
    try:
        await _await_listening(port)
        uri = f"ws://127.0.0.1:{port}"
        document = {
            "version": 2,
            "local_id": "fleet-a",
            "state_dir": "state",
            "licence_file": "licence.json",
            "licence_trust_store": "licence-trust.json",
            "scheduler": {
                "max_concurrency": 1,
                "max_pages": 1,
                "max_events": 1,
                "max_peer_seconds": 1,
            },
            "peers": [
                {"id": "workstation", "uri": uri, "interval": 1, "limit": 1, "health": {}},
                {"id": "other", "uri": uri, "interval": 1, "limit": 1, "health": {}},
                {"id": "plain", "uri": uri, "interval": 1, "limit": 1},
            ],
        }
        config = parse_fleet_config(json.dumps(document).encode(), tmp_path / "fleet.json")
        probers = configured_backlog_probers(config, {"workstation", "plain"}, {})
        backlog = await probers["workstation"]()
    finally:
        serve_task.cancel()
        await asyncio.gather(serve_task, return_exceptions=True)
    assert set(probers) == {"workstation"}
    assert backlog == ()
