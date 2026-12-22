# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — systemd notify, watchdog, and unit hardening tests
"""Verify real AF_UNIX sd_notify protocol, watchdog ticks, and unit hardening."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest
from synapse_channel.federation_api.models import (
    StoredEvent,
)
from synapse_channel.federation_api.peers import (
    EventFetcher,
)

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet import systemd_notify
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon
from synapse_fleet.systemd_notify import (
    MIN_WATCHDOG_HEARTBEAT_SECONDS,
    sd_notify,
    watchdog_interval_seconds,
)

ROOT = Path(__file__).resolve().parent.parent


_END_BESIDE_A_HEARTBEAT = """
import asyncio, json, os, socket, sys, time
from pathlib import Path

from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon

state, turns = Path(sys.argv[1]), int(sys.argv[2])
server = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
server.bind(os.environ["NOTIFY_SOCKET"])
server.setblocking(False)
slowing = []


def received():
    messages = []
    while True:
        try:
            messages.append(server.recv(4096).decode())
        except BlockingIOError:
            return messages


async def main():
    ended = asyncio.Event()

    async def slow_every_turn():
        while not ended.is_set():
            time.sleep(0.11)
            await asyncio.sleep(0)

    def fetcher(_link):
        async def fetch(_after_seq):
            while "WATCHDOG=1" not in received():
                await asyncio.sleep(0)
            slowing.append(asyncio.create_task(slow_every_turn()))
            time.sleep(0.11)
            for _ in range(turns):
                await asyncio.sleep(0)
            return []

        return fetch

    def stop():
        ended.set()
        return True

    link = PeerLink(peer_id="hub-b", uri="ws://127.0.0.1:9000", poll_interval=0.05)
    daemon = SyncDaemon(
        local_id="hub-a", links=[link], journal=PeerJournal(state), fetcher_factory=fetcher
    )
    await daemon.run(state_dir=str(state), stop=stop, sleeper=asyncio.sleep)
    await asyncio.gather(*slowing)


asyncio.run(main())
print(json.dumps(received()))
"""
"""A daemon whose event loop takes longer for every turn than the 0.1 s between heartbeats."""


def _receive_all(sock: socket.socket) -> list[str]:
    messages: list[str] = []
    sock.setblocking(False)
    while True:
        try:
            data = sock.recv(4096)
        except BlockingIOError:
            break
        messages.append(data.decode("utf-8"))
    return messages


def test_sd_notify_delivers_over_real_filesystem_unix_dgram_socket(tmp_path: Path) -> None:
    socket_path = tmp_path / "notify.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
        server.bind(str(socket_path))
        assert sd_notify("READY=1", notify_socket=str(socket_path)) is True
        assert sd_notify("WATCHDOG=1", env={"NOTIFY_SOCKET": str(socket_path)}) is True
        assert _receive_all(server) == ["READY=1", "WATCHDOG=1"]


def test_sd_notify_supports_abstract_socket_and_handles_unset_or_unreachable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    abstract_name = f"synapse-fleet-test-notify-{os.getpid()}"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
        server.bind(b"\x00" + abstract_name.encode("utf-8"))
        assert sd_notify("READY=1", notify_socket=f"@{abstract_name}") is True
        assert _receive_all(server) == ["READY=1"]

    # Relative paths must be rejected even if a real listening socket exists at that relative name.
    relative_sock = tmp_path / "relative.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as rel_server:
        rel_server.bind(str(relative_sock))
        monkeypatch.chdir(tmp_path)
        assert sd_notify("READY=1", notify_socket="relative.sock") is False
        assert _receive_all(rel_server) == []

    # Unset, empty, bare "@", and nonexistent socket paths return False cleanly.
    assert sd_notify("READY=1", env={}) is False
    assert sd_notify("READY=1", notify_socket="") is False
    assert sd_notify("READY=1", notify_socket="@") is False
    assert sd_notify("READY=1", notify_socket=str(tmp_path / "missing.sock")) is False

    # Invalid notification strings fail closed.
    for bad in ("", "   ", "READY=1\x00EXTRA"):
        with pytest.raises(ValueError, match="sd_notify state"):
            sd_notify(bad, notify_socket=str(tmp_path / "notify.sock"))

    # Non-AF_UNIX platforms return False without raising.
    class _NoUnixSocket:
        pass

    monkeypatch.setattr(systemd_notify, "socket", _NoUnixSocket())
    assert sd_notify("READY=1", notify_socket=str(tmp_path / "notify.sock")) is False


def test_watchdog_interval_honors_watchdog_usec_and_watchdog_pid() -> None:
    pid = os.getpid()
    assert watchdog_interval_seconds(env={}) is None
    assert watchdog_interval_seconds(env={"WATCHDOG_USEC": "not-an-int"}) is None
    assert watchdog_interval_seconds(env={"WATCHDOG_USEC": "0"}) is None
    assert watchdog_interval_seconds(env={"WATCHDOG_USEC": "-500"}) is None
    assert watchdog_interval_seconds(env={"WATCHDOG_USEC": "60000000"}) == 30.0
    assert (
        watchdog_interval_seconds(env={"WATCHDOG_USEC": "1000"}) == MIN_WATCHDOG_HEARTBEAT_SECONDS
    )
    assert (
        watchdog_interval_seconds(
            env={"WATCHDOG_USEC": "60000000", "WATCHDOG_PID": str(pid)}, pid=pid
        )
        == 30.0
    )
    assert (
        watchdog_interval_seconds(
            env={"WATCHDOG_USEC": "60000000", "WATCHDOG_PID": str(pid + 1)}, pid=pid
        )
        is None
    )
    assert (
        watchdog_interval_seconds(env={"WATCHDOG_USEC": "60000000", "WATCHDOG_PID": "bad"}, pid=pid)
        is None
    )


async def test_sync_daemon_emits_ready_watchdog_and_stopping_over_notify_socket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    socket_path = tmp_path / "sd.sock"
    state_dir = tmp_path / "state"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
        server.bind(str(socket_path))
        monkeypatch.setenv("NOTIFY_SOCKET", str(socket_path))
        monkeypatch.setenv("WATCHDOG_USEC", "200000")
        monkeypatch.setenv("WATCHDOG_PID", str(os.getpid()))

        def fetcher_factory(_link: PeerLink) -> EventFetcher:
            async def fetch(_after_seq: int) -> list[StoredEvent]:
                return []

            return fetch

        cycles = 0
        idle_heartbeats: list[str] = []

        def stop() -> bool:
            return cycles >= 1

        async def sleeper(_delay: float) -> None:
            nonlocal cycles
            cycles += 1
            # Drain cycle notifications, then stay idle across >2 watchdog intervals.
            _receive_all(server)
            await asyncio.sleep(0.35)
            idle_heartbeats.extend(_receive_all(server))

        daemon = SyncDaemon(
            local_id="hub-a",
            links=[PeerLink(peer_id="hub-b", uri="ws://127.0.0.1:9000", poll_interval=0.05)],
            journal=PeerJournal(state_dir),
            fetcher_factory=fetcher_factory,
        )
        await daemon.run(state_dir=str(state_dir), stop=stop, sleeper=sleeper)
        post_idle_messages = _receive_all(server)

    assert idle_heartbeats.count("WATCHDOG=1") >= 2
    assert post_idle_messages[-1] == "STOPPING=1"
    assert "WATCHDOG=1" in post_idle_messages


async def test_sync_daemon_emits_ready_before_first_watchdog_and_stopping_on_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    socket_path = tmp_path / "sd-order.sock"
    state_dir = tmp_path / "state-order"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
        server.bind(str(socket_path))
        monkeypatch.setenv("NOTIFY_SOCKET", str(socket_path))
        monkeypatch.delenv("WATCHDOG_USEC", raising=False)

        def fetcher_factory(_link: PeerLink) -> EventFetcher:
            async def fetch(_after_seq: int) -> list[StoredEvent]:
                return []

            return fetch

        async def sleeper(_delay: float) -> None:
            return None

        daemon = SyncDaemon(
            local_id="hub-a",
            links=[PeerLink(peer_id="hub-b", uri="ws://127.0.0.1:9000", poll_interval=0.05)],
            journal=PeerJournal(state_dir),
            fetcher_factory=fetcher_factory,
        )
        await daemon.run(state_dir=str(state_dir), stop=lambda: True, sleeper=sleeper)
        messages = _receive_all(server)

    assert messages == ["READY=1", "WATCHDOG=1", "STOPPING=1"]


@pytest.mark.parametrize("turns", [0, 1])
def test_sync_daemon_sends_no_heartbeat_after_the_stopping_notice(
    tmp_path: Path, turns: int
) -> None:
    """End the daemon in a turn of the event loop that also has a heartbeat to send.

    One heartbeat falls due in every second turn. The end comes in the same kind of turn
    for one of the two cases.
    """
    done = subprocess.run(
        [sys.executable, "-c", _END_BESIDE_A_HEARTBEAT, str(tmp_path / "state"), str(turns)],
        env={
            **os.environ,
            "NOTIFY_SOCKET": str(tmp_path / "sd.sock"),
            "WATCHDOG_USEC": "200000",
            "WATCHDOG_PID": "",
        },
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    messages = json.loads(done.stdout)
    assert messages.index("STOPPING=1") == len(messages) - 1


async def test_sync_daemon_skips_idle_watchdog_before_period_elapses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    socket_path = tmp_path / "sd-long.sock"
    state_dir = tmp_path / "state-long"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
        server.bind(str(socket_path))
        monkeypatch.setenv("NOTIFY_SOCKET", str(socket_path))
        monkeypatch.setenv("WATCHDOG_USEC", "10000000")
        monkeypatch.setenv("WATCHDOG_PID", str(os.getpid()))

        def fetcher_factory(_link: PeerLink) -> EventFetcher:
            async def fetch(_after_seq: int) -> list[StoredEvent]:
                return []

            return fetch

        cycles = 0
        idle_messages: list[str] = []

        def stop() -> bool:
            return cycles >= 1

        async def sleeper(_delay: float) -> None:
            nonlocal cycles
            cycles += 1
            _receive_all(server)
            # Wait just past one 0.5s root-watch tick, well before the 5.0s heartbeat period.
            await asyncio.sleep(0.55)
            idle_messages.extend(_receive_all(server))

        daemon = SyncDaemon(
            local_id="hub-a",
            links=[PeerLink(peer_id="hub-b", uri="ws://127.0.0.1:9000", poll_interval=0.05)],
            journal=PeerJournal(state_dir),
            fetcher_factory=fetcher_factory,
        )
        await daemon.run(state_dir=str(state_dir), stop=stop, sleeper=sleeper)

    assert idle_messages == []


@pytest.mark.parametrize(
    "unit_name",
    ["synapse-fleet-sync@.service", "synapse-fleet-user-sync@.service"],
)
def test_systemd_units_enforce_notify_watchdog_restart_limits_and_resource_caps(
    unit_name: str,
) -> None:
    unit = (ROOT / "deploy" / unit_name).read_text(encoding="utf-8")
    assert "Type=notify" in unit
    assert "Type=exec" not in unit
    assert "WatchdogSec=60s" in unit
    assert "StartLimitIntervalSec=300" in unit
    assert "StartLimitBurst=5" in unit
    # Shares of the host: a size fits one host and stops a sound daemon on another.
    names = ("MemoryHigh=", "MemoryMax=", "CPUQuota=")
    limits = [line for line in unit.splitlines() if line.startswith(names)]
    assert limits == ["MemoryHigh=20%", "MemoryMax=25%"]
    assert "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX" in unit
