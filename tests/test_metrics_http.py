# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — Prometheus metrics and HTTP health endpoint tests
"""Exercise bind validation, Prometheus/JSON rendering, routing, and live SyncDaemon serving."""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import sys
from pathlib import Path
from typing import cast

import pytest
from synapse_channel.core.multihub_follower import store_fetcher
from synapse_channel.core.persistence import EventStore

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.fleet_cli_parser import build_parser
from synapse_fleet.metrics_http import (
    MAX_REQUEST_HEAD_BYTES,
    MetricsHttpServer,
    parse_metrics_bind,
    render_health_document,
    render_prometheus_metrics,
)
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon
from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus


async def _raw_http(host: str, port: int, payload: bytes) -> bytes:
    """Send raw bytes to a local TCP server and return its complete response."""
    reader, writer = await asyncio.open_connection(host, port)
    try:
        if payload:
            writer.write(payload)
            await writer.drain()
        return await asyncio.wait_for(reader.read(), timeout=HANG_GUARD_SECONDS)
    finally:
        writer.close()
        await writer.wait_closed()


def _parse_response(raw: bytes) -> tuple[int, dict[str, str], bytes]:
    """Split a raw HTTP/1.1 response into status code, lower-cased headers, and body."""
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("ascii").split("\r\n")
    status_code = int(lines[0].split(" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    return status_code, headers, body


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("127.0.0.1:9108", ("127.0.0.1", 9108)),
        ("localhost:0", ("localhost", 0)),
        ("[::1]:9108", ("::1", 9108)),
        ("0.0.0.0:65535", ("0.0.0.0", 65535)),
    ],
)
def test_parse_metrics_bind_accepts_valid_addresses(raw: str, expected: tuple[str, int]) -> None:
    """Parse IPv4, hostname, ephemeral port, and bracketed IPv6 bind strings."""
    assert parse_metrics_bind(raw) == expected


@pytest.mark.parametrize(
    "invalid",
    [
        "",
        " 127.0.0.1:9108",
        "127.0.0.1:9108\n",
        "127.0.0.1",
        ":9108",
        "127.0.0.1:",
        "127.0.0.1:abc",
        "127.0.0.1:-1",
        "127.0.0.1:65536",
        "::1:9108",
        "[::1]",
        "[]:9108",
        "[::1]]:9108",
    ],
)
def test_parse_metrics_bind_rejects_malformed_addresses(invalid: str) -> None:
    """Reject missing ports, whitespace/control chars, malformed IPv6, and out-of-range ports."""
    with pytest.raises(ValueError):
        parse_metrics_bind(invalid)


def test_render_prometheus_and_health_documents_omit_secrets_and_escape_labels() -> None:
    """Render deterministic Prometheus 0.0.4 metrics and readiness/liveness documents."""
    status = SyncStatus(
        local_id="fleet-obs",
        written_at=1050.0,
        peers=[
            PeerSyncStatus(
                peer_id='hub-"a"\\1\n',
                cursor=42,
                last_success_at=1049.0,
                consecutive_failures=0,
                earlier_failures=2,
                caught_up=True,
                last_cycle_pages=3,
                last_cycle_events=17,
                clock_skew_seconds=-0.125,
            ),
            PeerSyncStatus(
                peer_id="hub-b",
                cursor=10,
                last_success_at=None,
                consecutive_failures=4,
                earlier_failures=0,
                last_error="secret-token-should-not-appear",
                caught_up=False,
                last_cycle_pages=0,
                last_cycle_events=0,
                clock_skew_seconds=None,
            ),
        ],
    )
    text = render_prometheus_metrics(status, started_at=1000.0, now=1060.0)
    assert "synapse_fleet_up 1\n" in text
    assert "synapse_fleet_uptime_seconds 60.000000\n" in text
    assert "synapse_fleet_status_age_seconds 10.000000\n" in text
    assert "synapse_fleet_peers_configured 2\n" in text
    assert "synapse_fleet_peers_healthy 1\n" in text
    assert 'synapse_fleet_peer_cursor{peer_id="hub-\\"a\\"\\\\1\\n"} 42\n' in text
    assert 'synapse_fleet_peer_consecutive_failures{peer_id="hub-b"} 4\n' in text
    assert 'synapse_fleet_peer_caught_up{peer_id="hub-b"} 0\n' in text
    assert (
        'synapse_fleet_peer_clock_skew_seconds{peer_id="hub-\\"a\\"\\\\1\\n"} -0.125000\n' in text
    )
    assert "secret-token-should-not-appear" not in text

    code_ready, body_ready = render_health_document(status, started_at=1000.0, now=1060.0)
    assert code_ready == 503
    assert body_ready["status"] == "degraded"
    assert body_ready["ready"] is False
    assert body_ready["peers_healthy"] == 1
    assert body_ready["peers_failing"] == 1

    code_live, body_live = render_health_document(
        status, started_at=1000.0, now=1060.0, liveness_only=True
    )
    assert code_live == 200
    assert body_live["status"] == "ok"
    assert body_live["ready"] is False

    empty_status = SyncStatus(local_id="fleet-empty", written_at=1050.0, peers=[])
    assert "synapse_fleet_peer_clock_skew_seconds" not in render_prometheus_metrics(
        empty_status, started_at=1000.0, now=1060.0
    )
    empty_code, empty_body = render_health_document(empty_status, started_at=1000.0, now=1060.0)
    assert empty_code == 200
    assert empty_body["ready"] is True


async def test_metrics_http_server_routes_defensive_errors_and_timeouts() -> None:
    """Exercise /metrics, /health, /healthz, HEAD, 405, 404, 400, 408, and EOF disconnect."""
    bad_timeouts: tuple[object, ...] = (0, -1.0, float("nan"), 10**400, True)
    for bad_timeout in bad_timeouts:
        with pytest.raises(ValueError, match="positive and finite"):
            MetricsHttpServer(
                "127.0.0.1:0",
                lambda: SyncStatus(local_id="x", written_at=1.0),
                request_timeout=cast("float", bad_timeout),
            )

    current = [
        SyncStatus(
            local_id="fleet-http",
            written_at=200.0,
            peers=[
                PeerSyncStatus(
                    peer_id="hub-a",
                    cursor=7,
                    last_success_at=199.0,
                    consecutive_failures=0,
                    caught_up=True,
                )
            ],
        )
    ]

    async with MetricsHttpServer(
        "127.0.0.1:0",
        lambda: current[0],
        clock=lambda: 210.0,
        request_timeout=0.15,
    ) as server:
        assert server.bound_address is not None
        host, port = server.bound_address

        code, headers, body = _parse_response(
            await _raw_http(host, port, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        assert code == 200
        assert headers["content-type"] == "text/plain; version=0.0.4; charset=utf-8"
        assert headers["cache-control"] == "no-store"
        assert headers["x-content-type-options"] == "nosniff"
        assert 'synapse_fleet_peer_cursor{peer_id="hub-a"} 7' in body.decode("utf-8")

        head_code, head_headers, head_body = _parse_response(
            await _raw_http(host, port, b"HEAD /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        assert head_code == 200
        assert int(head_headers["content-length"]) == len(body)
        assert head_body == b""

        h_code, h_headers, h_body = _parse_response(
            await _raw_http(host, port, b"GET /health?probe=1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        assert h_code == 200
        assert h_headers["content-type"] == "application/json; charset=utf-8"
        assert json.loads(h_body)["ready"] is True

        # Switch to degraded peer and verify /health=503 while /healthz=200
        current[0] = SyncStatus(
            local_id="fleet-http",
            written_at=205.0,
            peers=[PeerSyncStatus(peer_id="hub-a", cursor=7, consecutive_failures=2)],
        )
        d_code, _, d_body = _parse_response(
            await _raw_http(host, port, b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        assert d_code == 503
        assert json.loads(d_body)["status"] == "degraded"

        z_code, _, z_body = _parse_response(
            await _raw_http(host, port, b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        assert z_code == 200
        assert json.loads(z_body)["ready"] is False

        # 405, 404, 400 (non-ASCII, malformed line, oversized), 408, empty EOF
        m_code, _, _ = _parse_response(
            await _raw_http(host, port, b"POST /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        assert m_code == 405

        n_code, _, _ = _parse_response(
            await _raw_http(host, port, b"GET /nope HTTP/1.1\r\nHost: localhost\r\n\r\n")
        )
        assert n_code == 404

        b1_code, _, _ = _parse_response(await _raw_http(host, port, b"\xff\xfe\r\n\r\n"))
        assert b1_code == 400

        b2_code, _, _ = _parse_response(await _raw_http(host, port, b"GARBAGE\r\n\r\n"))
        assert b2_code == 400

        oversized = b"GET /metrics HTTP/1.1\r\nX-Pad: " + b"a" * (MAX_REQUEST_HEAD_BYTES + 32)
        b3_code, _, _ = _parse_response(await _raw_http(host, port, oversized))
        assert b3_code == 400

        # Empty EOF closes cleanly
        reader, writer = await asyncio.open_connection(host, port)
        writer.write_eof()
        assert await asyncio.wait_for(reader.read(), timeout=HANG_GUARD_SECONDS) == b""
        writer.close()
        await writer.wait_closed()

        # Slow client receives 408 Request Timeout
        t_reader, t_writer = await asyncio.open_connection(host, port)
        try:
            t_writer.write(b"GET /metrics HTTP/1.1\r\n")
            await t_writer.drain()
            raw_timeout = await asyncio.wait_for(t_reader.read(), timeout=HANG_GUARD_SECONDS)
            t_code, _, _ = _parse_response(raw_timeout)
            assert t_code == 408
        finally:
            t_writer.close()
            await t_writer.wait_closed()

    assert server.bound_address is None
    await server.close()  # idempotent


async def test_sync_daemon_serves_live_metrics_and_rejects_bad_bind(tmp_path: Path) -> None:
    """SyncDaemon.run serves live /metrics and /health, closes cleanly, and rejects bad binds."""
    args = build_parser().parse_args(["sync", "run", "--metrics-bind", "127.0.0.1:9108"])
    assert args.metrics_bind == "127.0.0.1:9108"

    state = tmp_path / "state"
    store = EventStore(tmp_path / "peer.db")
    try:
        store.append("ledger_task", {"task_id": "m1", "status": "open"})
        journal = PeerJournal(state)
        daemon = SyncDaemon(
            local_id="fleet-live-metrics",
            links=[PeerLink(peer_id="hub-b", uri="ws://unused", poll_interval=1.0)],
            journal=journal,
            fetcher_factory=lambda _: store_fetcher(store),
        )
        with pytest.raises(ValueError, match="HOST:PORT"):
            await daemon.run(
                state_dir=str(state),
                stop=lambda: True,
                sleeper=asyncio.sleep,
                metrics_bind="not-a-bind",
            )
        assert not (state / "status.json").exists()

        scraped: dict[str, object] = {}
        cycles = 0

        def should_stop() -> bool:
            nonlocal cycles
            cycles += 1
            return cycles >= 2

        async def scrape_during_sleep(_delay: float) -> None:
            assert daemon.metrics_address is not None
            host, port = daemon.metrics_address
            m_code, _, m_body = _parse_response(
                await _raw_http(host, port, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            )
            h_code, _, h_body = _parse_response(
                await _raw_http(host, port, b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            )
            scraped["metrics_code"] = m_code
            scraped["metrics_body"] = m_body.decode("utf-8")
            scraped["health_code"] = h_code
            scraped["health_json"] = json.loads(h_body)

        await daemon.run(
            state_dir=str(state),
            stop=should_stop,
            sleeper=scrape_during_sleep,
            metrics_bind="127.0.0.1:0",
        )
        assert daemon.metrics_address is None
        assert scraped["metrics_code"] == 200
        assert 'synapse_fleet_peer_cursor{peer_id="hub-b"} 1' in str(scraped["metrics_body"])
        assert scraped["health_code"] == 200
        health_payload = cast("dict[str, object]", scraped["health_json"])
        assert health_payload["ready"] is True
    finally:
        store.close()


async def test_concurrent_starts_share_one_listener_and_restart_after_close() -> None:
    """Repeated starts share the live socket and concurrent closes retire it."""
    server = MetricsHttpServer("127.0.0.1:0", lambda: SyncStatus(local_id="fleet", written_at=1.0))
    first, second = await asyncio.gather(server.start(), server.start())
    try:
        assert first == second == server.bound_address
        assert await server.start() == first
        assert (await _raw_http(*first, b"GET /healthz HTTP/1.1\r\n\r\n")).startswith(
            b"HTTP/1.1 200"
        )
    finally:
        await asyncio.gather(server.close(), server.close())
    assert server.bound_address is None
    with pytest.raises(OSError):
        await asyncio.open_connection(*first)
    async with server:
        assert server.bound_address is not None
        response = await _raw_http(*server.bound_address, b"GET /healthz HTTP/1.1\r\n\r\n")
        assert _parse_response(response)[0] == 200


async def test_close_retires_partial_requests_before_restart() -> None:
    """A partial request cannot access a later generation of the status provider."""
    polls = 0

    def status() -> SyncStatus:
        """Count the requests that reached a live provider."""
        nonlocal polls
        polls += 1
        return SyncStatus(local_id="fleet", written_at=1.0)

    server = MetricsHttpServer("127.0.0.1:0", status, request_timeout=10 * HANG_GUARD_SECONDS)
    address = await server.start()
    reader, writer = await asyncio.open_connection(*address)
    try:
        writer.write(b"GET /healthz HTTP/1.1\r\n")
        await writer.drain()
        # A full request on a second connection lets the first reach the server.
        response = await _raw_http(*address, b"GET /health HTTP/1.1\r\n\r\n")
        assert _parse_response(response)[0] == 200
        await asyncio.wait_for(server.close(), timeout=HANG_GUARD_SECONDS)
        async with server:
            assert await asyncio.wait_for(reader.read(), timeout=HANG_GUARD_SECONDS) == b""
            assert polls == 1
            assert server.bound_address is not None
            response = await _raw_http(*server.bound_address, b"GET /healthz HTTP/1.1\r\n\r\n")
            assert _parse_response(response)[0] == 200
            assert polls == 2
    finally:
        writer.close()
        await writer.wait_closed()
        await server.close()


async def test_client_reset_during_header_read_leaves_metrics_available() -> None:
    """Disconnect a real client mid-request and check the next scrape and loop errors."""
    loop = asyncio.get_running_loop()
    errors: list[str] = []
    previous = loop.get_exception_handler()
    loop.set_exception_handler(lambda _, context: errors.append(str(context)))
    try:
        async with MetricsHttpServer(
            "127.0.0.1:0", lambda: SyncStatus(local_id="fleet", written_at=1.0)
        ) as server:
            assert server.bound_address is not None
            address = server.bound_address
            with socket.socket() as client:
                client.setblocking(False)
                await loop.sock_connect(client, address)
                await loop.sock_sendall(client, b"GET /health HTTP/1.1\r\n")
                assert (
                    _parse_response(await _raw_http(*address, b"GET /health HTTP/1.1\r\n\r\n"))[0]
                    == 200
                )
                client.setsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_LINGER,
                    struct.pack("HH" if sys.platform == "win32" else "ii", 1, 0),
                )
            reply = await _raw_http(*address, b"GET /metrics HTTP/1.1\r\n\r\n")
            assert b"synapse_fleet_up 1" in reply
        assert not errors, errors
    finally:
        loop.set_exception_handler(previous)


async def test_close_during_accept_does_not_wait_for_a_request() -> None:
    """A connection queued when the listener stops must not hold up daemon shutdown."""
    loop = asyncio.get_running_loop()
    server = MetricsHttpServer(
        "127.0.0.1:0",
        lambda: SyncStatus(local_id="fleet", written_at=1.0),
        request_timeout=10 * HANG_GUARD_SECONDS,
    )
    with socket.socket() as client:
        client.setblocking(False)
        address = await server.start()
        try:
            await loop.sock_connect(client, address)
            await asyncio.wait_for(server.close(), timeout=HANG_GUARD_SECONDS)
            try:
                assert (
                    await asyncio.wait_for(loop.sock_recv(client, 1), timeout=HANG_GUARD_SECONDS)
                    == b""
                )
            except ConnectionResetError:
                # Closing a listener with a connection still in its queue resets that connection.
                pass
        finally:
            await server.close()
