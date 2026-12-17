# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — a peer hub's cross-hub forward backlog, read from Core /health
"""Read how many forwarded chats a peer hub still waits to deliver.

Core 0.99.30 and later report the backlog of a hub's durable forward outbox on
its ``/health`` endpoint. ``message_forward`` maps each peer hub with unanswered
forwarded chats to its ``pending`` count and ``oldest_pending_seconds``. A peer
that stopped answering shows up there long before anyone reads the event store.

The probe is one HTTP ``GET /health`` on the hub's own port, which is served only
when the hub runs with ``--metrics``. It uses the same TLS material as the peer's
WebSocket transport: the pinned certificate and, when configured, the client
identity. It sends the hub's metrics bearer token from an owner-only file. It
ignores proxy environment variables, follows no redirects, and bounds the
response. It never reads or reports a message body; the hub never sends one.
"""

from __future__ import annotations

import asyncio
import http.client
import json
import math
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from synapse_fleet.token_source import TokenSource, redact_secret

DEFAULT_FORWARD_BACKLOG_WARN_SECONDS = 300.0
"""Age, in seconds, of the oldest unanswered forward past which the doctor warns.

A reachable peer answers a forward within seconds; the origin retries with a
backoff capped at five minutes. A forward still waiting after that is a peer that
is down, refusing, or misconfigured, not one that is merely slow.
"""

DEFAULT_HEALTH_TIMEOUT = 10.0
"""Seconds the health probe waits to connect and for each read."""

MAX_HEALTH_BYTES = 1 << 20
"""Largest health document the probe accepts."""

_MAX_PEER_HUB_CHARS = 256


class ForwardBacklogError(RuntimeError):
    """The health probe failed, or the hub's answer is not a valid health document."""


@dataclass(frozen=True)
class ForwardBacklog:
    """Unanswered forwarded chats from the probed hub to one of its peer hubs.

    Attributes
    ----------
    peer_hub : str
        The peer hub the forwarded chats are addressed to.
    pending : int
        Forwarded chats still waiting for that peer's answer.
    oldest_pending_seconds : float
        Age of the oldest of them, measured by the probed hub.
    """

    peer_hub: str
    pending: int
    oldest_pending_seconds: float


ForwardBacklogProber = Callable[[], Awaitable[tuple[ForwardBacklog, ...] | None]]
"""Returns one peer's backlog, or ``None`` when the hub does not report one."""


def health_endpoint(uri: str) -> tuple[str, str, int]:
    """Return the HTTP scheme, host and port serving ``/health`` for a hub URI.

    Parameters
    ----------
    uri : str
        The peer hub's ``ws://`` or ``wss://`` URI.

    Returns
    -------
    tuple[str, str, int]
        ``http`` or ``https``, the host, and the port (80 or 443 when absent).

    Raises
    ------
    ForwardBacklogError
        When the URI is not an absolute ``ws://`` or ``wss://`` URI.
    """
    try:
        parsed = urlsplit(uri)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ForwardBacklogError("peer uri is malformed") from None
    if parsed.scheme not in {"ws", "wss"} or not host:
        raise ForwardBacklogError("peer uri must be an absolute ws:// or wss:// URI")
    secure = parsed.scheme == "wss"
    return ("https" if secure else "http", host, port or (443 if secure else 80))


def _peer_hub_name(value: str) -> str:
    """Return a peer-hub name that is safe to print, or raise."""
    if (
        not value
        or len(value) > _MAX_PEER_HUB_CHARS
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise ForwardBacklogError("health message_forward names an invalid peer hub")
    return value


def _count(value: object) -> int:
    """Return a nonnegative integer, refusing booleans and other types."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ForwardBacklogError("health message_forward pending must be a nonnegative integer")
    return value


def _age(value: object) -> float:
    """Return a finite nonnegative number of seconds, refusing booleans."""
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or not math.isfinite(value)
        or value < 0
    ):
        raise ForwardBacklogError(
            "health message_forward oldest_pending_seconds must be finite and nonnegative"
        )
    return float(value)


def parse_forward_backlog(document: object) -> tuple[ForwardBacklog, ...] | None:
    """Return the forward backlog carried by a Core health document.

    Parameters
    ----------
    document : object
        The decoded ``/health`` JSON document.

    Returns
    -------
    tuple[ForwardBacklog, ...] | None
        One entry per peer hub, sorted by name; empty when nothing waits.
        ``None`` when the document has no ``message_forward`` field, which is
        a hub older than Core 0.99.30.

    Raises
    ------
    ForwardBacklogError
        When the document or its ``message_forward`` field is malformed. Extra
        fields in an entry are ignored so a later Core may add detail.
    """
    if not isinstance(document, dict):
        raise ForwardBacklogError("health document must be a JSON object")
    if "message_forward" not in document:
        return None
    raw = document["message_forward"]
    if not isinstance(raw, dict):
        raise ForwardBacklogError("health message_forward must be an object")
    backlog: list[ForwardBacklog] = []
    for peer_hub in sorted(raw):
        entry = raw[peer_hub]
        if not isinstance(entry, dict) or not {"pending", "oldest_pending_seconds"} <= set(entry):
            raise ForwardBacklogError(
                "health message_forward entries need pending and oldest_pending_seconds"
            )
        backlog.append(
            ForwardBacklog(
                peer_hub=_peer_hub_name(peer_hub),
                pending=_count(entry["pending"]),
                oldest_pending_seconds=_age(entry["oldest_pending_seconds"]),
            )
        )
    return tuple(backlog)


def forward_backlog_warnings(
    backlog: tuple[ForwardBacklog, ...], *, max_age_seconds: float
) -> tuple[str, ...]:
    """Return one warning per peer hub whose oldest forward is older than the limit.

    Parameters
    ----------
    backlog : tuple[ForwardBacklog, ...]
        The probed hub's backlog.
    max_age_seconds : float
        Age past which a waiting forward needs attention.

    Returns
    -------
    tuple[str, ...]
        Warnings in peer-hub order.
    """
    return tuple(
        f"forward backlog to {item.peer_hub}: {item.pending} pending, "
        f"oldest {item.oldest_pending_seconds:.0f}s"
        for item in backlog
        if item.pending > 0 and item.oldest_pending_seconds > max_age_seconds
    )


def render_forward_backlog(backlog: tuple[ForwardBacklog, ...]) -> str:
    """Return a one-line operator rendering of a backlog.

    Parameters
    ----------
    backlog : tuple[ForwardBacklog, ...]
        The probed hub's backlog.

    Returns
    -------
    str
        ``none`` when nothing waits, otherwise ``HUB=N (oldest Ss)`` per peer hub.
    """
    if not backlog:
        return "none"
    return ", ".join(
        f"{item.peer_hub}={item.pending} (oldest {item.oldest_pending_seconds:.0f}s)"
        for item in backlog
    )


def _refusal_reason(body: bytes) -> str:
    """Return a short printable excerpt of a refusal body."""
    text = body[:200].decode("utf-8", errors="replace")
    printable = "".join(character if character.isprintable() else " " for character in text)
    return " ".join(printable.split())[:80]


def fetch_health_document(
    uri: str,
    *,
    token: str | None,
    ssl_context: ssl.SSLContext | None,
    timeout: float = DEFAULT_HEALTH_TIMEOUT,
) -> object:
    """Fetch and decode one hub's ``/health`` document.

    Parameters
    ----------
    uri : str
        The peer hub's WebSocket URI; ``/health`` is served on the same port.
    token : str | None
        The hub's metrics bearer token, or ``None`` for an unauthenticated endpoint.
    ssl_context : ssl.SSLContext | None
        Client TLS context for a ``wss://`` hub; ``None`` uses the system trust store.
    timeout : float, default=DEFAULT_HEALTH_TIMEOUT
        Seconds to wait for the connection and each read.

    Returns
    -------
    object
        The decoded JSON document.

    Raises
    ------
    ForwardBacklogError
        On a transport failure, a non-200 answer, an oversized body, or a body
        that is not UTF-8 JSON. The token never appears in the message.
    """
    scheme, host, port = health_endpoint(uri)
    connection: http.client.HTTPConnection
    if scheme == "https":
        context = ssl_context if ssl_context is not None else ssl.create_default_context()
        connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    else:
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
    headers = {"Accept": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    try:
        connection.request("GET", "/health", headers=headers)
        response = connection.getresponse()
        status = response.status
        body = response.read(MAX_HEALTH_BYTES + 1)
    except (OSError, http.client.HTTPException) as exc:
        detail = redact_secret(f"{type(exc).__name__}: {exc}", token)
        raise ForwardBacklogError(f"health probe failed: {detail}"[:200]) from None
    finally:
        connection.close()
    if status == 401:
        raise ForwardBacklogError("health probe unauthorised: check the health token_file")
    if status != 200:
        reason = redact_secret(_refusal_reason(body), token)
        suffix = f": {reason}" if reason else ""
        raise ForwardBacklogError(f"health probe answered HTTP {status}{suffix}")
    if len(body) > MAX_HEALTH_BYTES:
        raise ForwardBacklogError(f"health document exceeds {MAX_HEALTH_BYTES} bytes")
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ForwardBacklogError("health document is not UTF-8 JSON") from None


def forward_backlog_prober(
    uri: str,
    *,
    token_source: TokenSource | None,
    ssl_context: ssl.SSLContext | None,
    timeout: float = DEFAULT_HEALTH_TIMEOUT,
) -> ForwardBacklogProber:
    """Build the probe for one peer hub.

    Parameters
    ----------
    uri : str
        The peer hub's WebSocket URI.
    token_source : TokenSource | None
        Owner-only source of the hub's metrics token, read on every probe;
        ``None`` for an unauthenticated endpoint.
    ssl_context : ssl.SSLContext | None
        Client TLS context for a ``wss://`` hub (pinned, optionally with the
        client identity); ``None`` uses the system trust store.
    timeout : float, default=DEFAULT_HEALTH_TIMEOUT
        Seconds to wait for the connection and each read.

    Returns
    -------
    ForwardBacklogProber
        An async callable returning the backlog, or ``None`` for an older Core.
    """

    async def _probe() -> tuple[ForwardBacklog, ...] | None:
        token = None if token_source is None else token_source.read().value
        document = await asyncio.to_thread(
            fetch_health_document, uri, token=token, ssl_context=ssl_context, timeout=timeout
        )
        return parse_forward_backlog(document)

    return _probe
