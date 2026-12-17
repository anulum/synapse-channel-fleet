# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — zero-dependency systemd sd_notify & watchdog client
"""Emit systemd readiness, watchdog, and stopping notifications over AF_UNIX."""

from __future__ import annotations

import os
import socket
from collections.abc import Mapping

MIN_WATCHDOG_HEARTBEAT_SECONDS = 0.1
"""Lower bound on the derived watchdog heartbeat period."""


def _socket_address(raw_socket: str) -> bytes | str | None:
    """Resolve a systemd ``NOTIFY_SOCKET`` path or Linux abstract socket name."""
    if not raw_socket:
        return None
    if raw_socket.startswith("@"):
        if len(raw_socket) < 2:
            return None
        return b"\x00" + raw_socket[1:].encode("utf-8")
    if raw_socket.startswith("/"):
        return raw_socket
    return None


def sd_notify(
    state: str,
    *,
    notify_socket: str | None = None,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Send one ``sd_notify`` datagram when running under a systemd notify socket.

    Parameters
    ----------
    state : str
        Newline-separated systemd notification fields (for example
        ``"READY=1"``, ``"WATCHDOG=1"``, or ``"STOPPING=1"``).
    notify_socket : str | None, default=None
        Explicit socket address override; defaults to ``NOTIFY_SOCKET`` in
        ``env`` (or ``os.environ``).
    env : Mapping[str, str] | None, default=None
        Environment mapping consulted when ``notify_socket`` is omitted.

    Returns
    -------
    bool
        ``True`` when the datagram was transmitted, ``False`` when no valid
        notify socket is configured, AF_UNIX is unavailable, or delivery fails.

    Raises
    ------
    ValueError
        If ``state`` is empty or contains NUL bytes.
    """
    if not isinstance(state, str) or not state.strip() or "\x00" in state:
        raise ValueError("sd_notify state must be a non-empty string without NUL bytes")
    if not hasattr(socket, "AF_UNIX"):
        return False
    source_env = os.environ if env is None else env
    raw_socket = source_env.get("NOTIFY_SOCKET", "") if notify_socket is None else notify_socket
    address = _socket_address(raw_socket)
    if address is None:
        return False
    payload = state.encode("utf-8")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.sendto(payload, address)
    except OSError:
        return False
    return True


def watchdog_interval_seconds(
    *,
    env: Mapping[str, str] | None = None,
    pid: int | None = None,
) -> float | None:
    """Return the recommended heartbeat interval from ``WATCHDOG_USEC``.

    Honors ``WATCHDOG_PID`` when present so child processes do not spoof the
    supervised daemon's watchdog timer. Returns half of ``WATCHDOG_USEC``
    (floored at :data:`MIN_WATCHDOG_HEARTBEAT_SECONDS`) so at least two
    heartbeats fire per watchdog period.

    Parameters
    ----------
    env : Mapping[str, str] | None, default=None
        Environment mapping; defaults to ``os.environ``.
    pid : int | None, default=None
        Process id compared against ``WATCHDOG_PID``; defaults to
        :func:`os.getpid`.

    Returns
    -------
    float or None
        Heartbeat interval in seconds, or ``None`` when watchdog supervision is
        disabled, malformed, or targeted at another PID.
    """
    source_env = os.environ if env is None else env
    raw_usec = source_env.get("WATCHDOG_USEC", "").strip()
    if not raw_usec:
        return None
    raw_pid = source_env.get("WATCHDOG_PID", "").strip()
    if raw_pid:
        try:
            target_pid = int(raw_pid)
        except ValueError:
            return None
        current_pid = os.getpid() if pid is None else pid
        if target_pid != current_pid:
            return None
    try:
        usec = int(raw_usec)
    except ValueError:
        return None
    if usec <= 0:
        return None
    return max(MIN_WATCHDOG_HEARTBEAT_SECONDS, usec / 2_000_000.0)
