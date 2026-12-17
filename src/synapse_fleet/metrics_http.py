# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — read-only Prometheus metrics and health HTTP endpoint
"""Serve live ``SyncDaemon`` Prometheus metrics and JSON health over HTTP.

The endpoint is strictly optional, disabled unless explicitly bound via
``--metrics-bind HOST:PORT``, and exposes only operational counts, cursors,
failure streaks, clock skew, and readiness state — never peer URIs, tokens,
certificates, or coordination payload bodies.
"""

from __future__ import annotations

import asyncio
import json
import math
import time
from collections.abc import Callable
from types import TracebackType

from synapse_fleet.sync_status import SyncStatus

DEFAULT_REQUEST_TIMEOUT_SECONDS = 2.0
"""Maximum seconds allowed for one client to send its HTTP request head."""

MAX_REQUEST_HEAD_BYTES = 4096
"""Maximum bytes accepted for one HTTP request head before returning 400."""

_PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
_JSON_CONTENT_TYPE = "application/json; charset=utf-8"
_MAX_PORT = 65535


def parse_metrics_bind(value: str) -> tuple[str, int]:
    """Parse and strictly validate a ``HOST:PORT`` or ``[IPv6]:PORT`` address.

    Parameters
    ----------
    value : str
        Operator bind address such as ``127.0.0.1:9108`` or ``[::1]:9108``.
        Port ``0`` requests an ephemeral port from the operating system.

    Returns
    -------
    tuple[str, int]
        Validated ``(host, port)`` pair.

    Raises
    ------
    ValueError
        If ``value`` is blank, contains whitespace or control characters,
        omits the port, or names an invalid port.
    """
    if not isinstance(value, str) or not value:
        raise ValueError("metrics bind address must be a non-empty HOST:PORT string")
    if value != value.strip() or any(
        character.isspace() or ord(character) < 32 or ord(character) == 127 for character in value
    ):
        raise ValueError("metrics bind address must not contain whitespace or control characters")
    if value.startswith("["):
        host_part, separator, port_text = value[1:].partition("]:")
        if not separator or not host_part or "]" in host_part:
            raise ValueError("IPv6 metrics bind address must use [HOST]:PORT form")
        host = host_part
    else:
        host, separator, port_text = value.rpartition(":")
        if not separator or not host or ":" in host:
            raise ValueError("metrics bind address must use HOST:PORT form")
    if not port_text or not port_text.isascii() or not port_text.isdigit():
        raise ValueError("metrics bind port must be a decimal integer between 0 and 65535")
    port = int(port_text)
    if port < 0 or port > _MAX_PORT:
        raise ValueError("metrics bind port must be between 0 and 65535")
    return host, port


def _escape_label(value: str) -> str:
    """Escape a Prometheus label value according to the text exposition spec."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus_metrics(
    status: SyncStatus,
    *,
    started_at: float,
    now: float,
) -> str:
    """Render one ``SyncStatus`` snapshot in Prometheus 0.0.4 text format.

    Parameters
    ----------
    status : SyncStatus
        Current daemon snapshot.
    started_at : float
        UNIX timestamp when the metrics server started.
    now : float
        Current UNIX timestamp.

    Returns
    -------
    str
        Complete Prometheus text exposition body terminated by a newline.
    """
    uptime = max(0.0, now - started_at)
    status_age = max(0.0, now - status.written_at)
    healthy_peers = sum(
        1
        for peer in status.peers
        if peer.consecutive_failures == 0 and peer.last_success_at is not None
    )
    lines: list[str] = [
        "# HELP synapse_fleet_up Whether the Fleet sync daemon metrics server is serving.",
        "# TYPE synapse_fleet_up gauge",
        "synapse_fleet_up 1",
        "# HELP synapse_fleet_uptime_seconds Seconds since the Fleet sync daemon started.",
        "# TYPE synapse_fleet_uptime_seconds gauge",
        f"synapse_fleet_uptime_seconds {uptime:.6f}",
        "# HELP synapse_fleet_status_age_seconds Age of the latest sync status snapshot.",
        "# TYPE synapse_fleet_status_age_seconds gauge",
        f"synapse_fleet_status_age_seconds {status_age:.6f}",
        "# HELP synapse_fleet_peers_configured Number of configured peer links.",
        "# TYPE synapse_fleet_peers_configured gauge",
        f"synapse_fleet_peers_configured {len(status.peers)}",
        "# HELP synapse_fleet_peers_healthy Peers with zero failures and a recorded success.",
        "# TYPE synapse_fleet_peers_healthy gauge",
        f"synapse_fleet_peers_healthy {healthy_peers}",
        "# HELP synapse_fleet_peer_cursor Highest durably mirrored sequence per peer.",
        "# TYPE synapse_fleet_peer_cursor gauge",
    ]
    for peer in status.peers:
        label = _escape_label(peer.peer_id)
        lines.append(f'synapse_fleet_peer_cursor{{peer_id="{label}"}} {peer.cursor}')

    lines.extend(
        [
            "# HELP synapse_fleet_peer_consecutive_failures Current failure streak per peer.",
            "# TYPE synapse_fleet_peer_consecutive_failures gauge",
        ]
    )
    for peer in status.peers:
        label = _escape_label(peer.peer_id)
        lines.append(
            f'synapse_fleet_peer_consecutive_failures{{peer_id="{label}"}} '
            f"{peer.consecutive_failures}"
        )

    lines.extend(
        [
            "# HELP synapse_fleet_peer_earlier_failures Cumulative recovered failures per peer.",
            "# TYPE synapse_fleet_peer_earlier_failures gauge",
        ]
    )
    for peer in status.peers:
        label = _escape_label(peer.peer_id)
        lines.append(
            f'synapse_fleet_peer_earlier_failures{{peer_id="{label}"}} {peer.earlier_failures}'
        )

    lines.extend(
        [
            "# HELP synapse_fleet_peer_caught_up Whether latest cycle caught up (1 or 0).",
            "# TYPE synapse_fleet_peer_caught_up gauge",
        ]
    )
    for peer in status.peers:
        label = _escape_label(peer.peer_id)
        caught = 1 if peer.caught_up is True else 0
        lines.append(f'synapse_fleet_peer_caught_up{{peer_id="{label}"}} {caught}')

    lines.extend(
        [
            "# HELP synapse_fleet_peer_last_cycle_events Events appended in latest peer cycle.",
            "# TYPE synapse_fleet_peer_last_cycle_events gauge",
        ]
    )
    for peer in status.peers:
        label = _escape_label(peer.peer_id)
        lines.append(
            f'synapse_fleet_peer_last_cycle_events{{peer_id="{label}"}} {peer.last_cycle_events}'
        )

    lines.extend(
        [
            "# HELP synapse_fleet_peer_last_cycle_pages Pages fetched in latest peer cycle.",
            "# TYPE synapse_fleet_peer_last_cycle_pages gauge",
        ]
    )
    for peer in status.peers:
        label = _escape_label(peer.peer_id)
        lines.append(
            f'synapse_fleet_peer_last_cycle_pages{{peer_id="{label}"}} {peer.last_cycle_pages}'
        )

    skew_lines = [
        f'synapse_fleet_peer_clock_skew_seconds{{peer_id="{_escape_label(peer.peer_id)}"}} '
        f"{peer.clock_skew_seconds:.6f}"
        for peer in status.peers
        if peer.clock_skew_seconds is not None and math.isfinite(peer.clock_skew_seconds)
    ]
    if skew_lines:
        lines.extend(
            [
                "# HELP synapse_fleet_peer_clock_skew_seconds Measured peer clock skew in seconds.",
                "# TYPE synapse_fleet_peer_clock_skew_seconds gauge",
                *skew_lines,
            ]
        )
    return "\n".join(lines) + "\n"


def render_health_document(
    status: SyncStatus,
    *,
    started_at: float,
    now: float,
    liveness_only: bool = False,
) -> tuple[int, dict[str, object]]:
    """Build the HTTP status code and JSON health body for ``/health`` or ``/healthz``.

    Parameters
    ----------
    status : SyncStatus
        Current daemon snapshot.
    started_at : float
        UNIX timestamp when the metrics server started.
    now : float
        Current UNIX timestamp.
    liveness_only : bool, default=False
        When ``True`` (``/healthz``), report ``200 OK`` whenever the daemon loop
        is serving even while peers are degraded.

    Returns
    -------
    tuple[int, dict[str, object]]
        HTTP status code (``200`` or ``503``) and content-minimized JSON body.
    """
    peers_total = len(status.peers)
    peers_healthy = sum(
        1
        for peer in status.peers
        if peer.consecutive_failures == 0 and peer.last_success_at is not None
    )
    peers_failing = sum(1 for peer in status.peers if peer.consecutive_failures > 0)
    peers_caught_up = sum(1 for peer in status.peers if peer.caught_up is True)
    ready = peers_total == 0 or peers_healthy == peers_total
    ok = True if liveness_only else ready
    return (
        200 if ok else 503,
        {
            "status": "ok" if ok else "degraded",
            "ready": ready,
            "local_id": status.local_id,
            "uptime_seconds": round(max(0.0, now - started_at), 3),
            "written_at": status.written_at,
            "peers_total": peers_total,
            "peers_healthy": peers_healthy,
            "peers_failing": peers_failing,
            "peers_caught_up": peers_caught_up,
        },
    )


def _format_http_response(
    status_code: int,
    reason: str,
    *,
    content_type: str,
    body: bytes,
    head_only: bool,
) -> bytes:
    """Format one bounded HTTP/1.1 response with defensive headers."""
    headers = (
        f"HTTP/1.1 {status_code} {reason}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    return headers if head_only else headers + body


class MetricsHttpServer:
    """Async read-only HTTP server exposing ``/metrics``, ``/health``, and ``/healthz``.

    Parameters
    ----------
    bind : str
        Validated ``HOST:PORT`` or ``[IPv6]:PORT`` listen address.
    status_provider : Callable[[], SyncStatus]
        Zero-argument callable returning the latest ``SyncStatus`` snapshot.
    clock : Callable[[], float], default=time.time
        UNIX wall-clock callable used for uptime and status age calculations.
    request_timeout : float, default=DEFAULT_REQUEST_TIMEOUT_SECONDS
        Maximum seconds waited for a client's HTTP request head.

    Raises
    ------
    ValueError
        If the request timeout is not positive and finite.
    """

    def __init__(
        self,
        bind: str,
        status_provider: Callable[[], SyncStatus],
        *,
        clock: Callable[[], float] = time.time,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT_SECONDS,
    ) -> None:
        self._host, self._port = parse_metrics_bind(bind)
        if (
            isinstance(request_timeout, bool)
            or not isinstance(request_timeout, int | float)
            or not math.isfinite(request_timeout)
            or request_timeout <= 0
        ):
            raise ValueError("metrics request timeout must be positive and finite")
        self._status_provider = status_provider
        self._clock = clock
        self._request_timeout = float(request_timeout)
        self._started_at: float = 0.0
        self._lifecycle = asyncio.Lock()
        self._clients: dict[asyncio.StreamWriter, asyncio.Task[None]] = {}
        self._server: asyncio.Server | None = None
        self._bound_address: tuple[str, int] | None = None

    @property
    def bound_address(self) -> tuple[str, int] | None:
        """Return the active ``(host, port)`` tuple while serving, else ``None``."""
        return self._bound_address

    async def start(self) -> tuple[str, int]:
        """Start one listener, returning its current address on repeated calls."""
        async with self._lifecycle:
            if self._bound_address is not None:
                return self._bound_address
            clients = self._clients

            async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                """Keep late accepts from a stopped listener out of its replacement."""
                task = asyncio.current_task()
                try:
                    if clients is self._clients and task is not None:
                        clients[writer] = task
                        await self._handle_client(reader, writer)
                finally:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except OSError:
                        pass
                    finally:
                        clients.pop(writer, None)

            self._started_at = self._clock()
            server = await asyncio.start_server(serve, host=self._host, port=self._port, backlog=32)
            sockname = server.sockets[0].getsockname()
            self._server = server
            self._bound_address = (str(sockname[0]), int(sockname[1]))
            return self._bound_address

    async def close(self) -> None:
        """Stop accepting requests and retire all clients before permitting a restart."""
        async with self._lifecycle:
            server = self._server
            if server is None:
                return
            self._server = None
            self._bound_address = None
            clients, self._clients = self._clients, {}
            server.close()
            for writer, task in clients.items():
                writer.transport.abort()
                task.cancel()
            await asyncio.gather(*clients.values(), return_exceptions=True)
            await server.wait_closed()

    async def __aenter__(self) -> MetricsHttpServer:
        """Start serving when entering an async context manager."""
        await self.start()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Close the HTTP listener when exiting an async context manager."""
        await self.close()

    async def _read_request_head(self, reader: asyncio.StreamReader) -> bytes | None:
        """Read up to ``MAX_REQUEST_HEAD_BYTES`` until the HTTP header terminator."""
        chunks = bytearray()
        while True:
            chunk = await reader.read(min(1024, MAX_REQUEST_HEAD_BYTES + 1 - len(chunks)))
            if not chunk:
                return bytes(chunks) if chunks else None
            chunks.extend(chunk)
            if b"\r\n\r\n" in chunks:
                return bytes(chunks)
            if len(chunks) > MAX_REQUEST_HEAD_BYTES:
                raise ValueError("request head exceeds maximum size")

    def _build_response(self, request_head: bytes) -> bytes:
        """Route one validated HTTP request head to ``/metrics``, ``/health``, or ``/healthz``."""
        first_line = request_head.split(b"\r\n", 1)[0]
        try:
            request_line = first_line.decode("ascii")
        except UnicodeDecodeError:
            return _format_http_response(
                400,
                "Bad Request",
                content_type=_JSON_CONTENT_TYPE,
                body=b'{"error":"bad request"}\n',
                head_only=False,
            )
        parts = request_line.split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
            return _format_http_response(
                400,
                "Bad Request",
                content_type=_JSON_CONTENT_TYPE,
                body=b'{"error":"bad request"}\n',
                head_only=False,
            )
        method, raw_target, _version = parts
        if method not in {"GET", "HEAD"}:
            return _format_http_response(
                405,
                "Method Not Allowed",
                content_type=_JSON_CONTENT_TYPE,
                body=b'{"error":"method not allowed"}\n',
                head_only=False,
            )
        head_only = method == "HEAD"
        path = raw_target.split("?", 1)[0]
        now = self._clock()
        if path == "/metrics":
            body = render_prometheus_metrics(
                self._status_provider(),
                started_at=self._started_at,
                now=now,
            ).encode("utf-8")
            return _format_http_response(
                200,
                "OK",
                content_type=_PROMETHEUS_CONTENT_TYPE,
                body=body,
                head_only=head_only,
            )
        if path in {"/health", "/healthz"}:
            code, payload = render_health_document(
                self._status_provider(),
                started_at=self._started_at,
                now=now,
                liveness_only=(path == "/healthz"),
            )
            body = (json.dumps(payload, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
            return _format_http_response(
                code,
                "OK" if code == 200 else "Service Unavailable",
                content_type=_JSON_CONTENT_TYPE,
                body=body,
                head_only=head_only,
            )
        return _format_http_response(
            404,
            "Not Found",
            content_type=_JSON_CONTENT_TYPE,
            body=b'{"error":"not found"}\n',
            head_only=head_only,
        )

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Serve one bounded request on a connection owned by the listener."""
        try:
            try:
                head = await asyncio.wait_for(
                    self._read_request_head(reader),
                    timeout=self._request_timeout,
                )
            except TimeoutError:
                writer.write(
                    _format_http_response(
                        408,
                        "Request Timeout",
                        content_type=_JSON_CONTENT_TYPE,
                        body=b'{"error":"request timeout"}\n',
                        head_only=False,
                    )
                )
                await writer.drain()
                return
            except ValueError:
                writer.write(
                    _format_http_response(
                        400,
                        "Bad Request",
                        content_type=_JSON_CONTENT_TYPE,
                        body=b'{"error":"bad request"}\n',
                        head_only=False,
                    )
                )
                await writer.drain()
                return
            if head is None:
                return
            writer.write(self._build_response(head))
            await writer.drain()
        except OSError:
            return
