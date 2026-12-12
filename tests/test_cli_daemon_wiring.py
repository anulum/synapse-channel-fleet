# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the operator CLI
"""Daemon callback, idle wake and export argument wiring."""

from __future__ import annotations

import asyncio
import json
import signal
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path

import pytest
from synapse_channel.core.multihub_follower import store_fetcher
from synapse_channel.core.persistence import EventStore

from synapse_fleet.daemon_lifecycle import run_daemon
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon
from synapse_fleet.sync_status import read_status


@pytest.fixture
def peer(tmp_path: Path) -> Iterator[EventStore]:
    """Provide a durable source with one real event for the local follower."""
    with closing(EventStore(tmp_path / "peer.db")) as store:
        store.append("ledger_task", {"task_id": "first", "status": "open"})
        yield store


def _daemon(peer: EventStore, state: Path, interval: float = 3600) -> SyncDaemon:
    """Build a writer using Core's store transport and a fresh Fleet journal."""
    return SyncDaemon(
        local_id="fleet",
        links=[PeerLink(peer_id="hub-b", uri="ws://localhost", poll_interval=interval)],
        journal=PeerJournal(state),
        fetcher_factory=lambda _: store_fetcher(peer),
    )


async def test_run_daemon_registers_signal_handler_that_stops(
    tmp_path: Path, peer: EventStore
) -> None:
    """Wake an hour-long wait without cancelling the writer or leaking a stop handler."""
    state = tmp_path / "state"
    daemon = _daemon(peer, state)
    original = signal.getsignal(signal.SIGINT)
    async with asyncio.TaskGroup() as group:
        writer = group.create_task(run_daemon(daemon, str(state), once=False))
        async with asyncio.timeout(10):
            while read_status(state) is None:
                await asyncio.sleep(0.01)
            assert not writer.done()
            assert callable(signal.getsignal(signal.SIGINT))
            assert signal.getsignal(signal.SIGINT) is not original
            signal.raise_signal(signal.SIGINT)
            await writer
    assert not writer.cancelled()
    assert signal.getsignal(signal.SIGINT) is original
    assert PeerJournal(state).cursor("hub-b") == 1
    assert daemon.metrics_address is None
    assert list(tmp_path.glob("*.json")) == []


async def test_run_daemon_tolerates_loop_without_signal_support(
    tmp_path: Path, peer: EventStore
) -> None:
    """Run once using native handlers and restore the host's ignored signal disposition."""
    state = tmp_path / "state"
    previous = signal.signal(signal.SIGTERM, signal.SIG_IGN)
    try:
        await run_daemon(_daemon(peer, state), str(state), once=True)
        assert signal.getsignal(signal.SIGTERM) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGTERM, previous)
    assert PeerJournal(state).cursor("hub-b") == 1


async def test_run_daemon_forwards_the_studio_export_pair(tmp_path: Path, peer: EventStore) -> None:
    """Read the actual Studio export and verify the forwarded source and mirrored task."""
    state = tmp_path / "state"
    export_file = tmp_path / "mirror.json"
    daemon = _daemon(peer, state)
    await run_daemon(daemon, str(state), once=True, export_file=str(export_file), source_id="lab")
    document = json.loads(export_file.read_text())
    assert document["source_id"] == "lab"
    assert document["snapshot"]["tasks"][0]["task_id"] == "first"
    assert daemon.metrics_address is None


async def test_run_daemon_forwards_metrics_bind(tmp_path: Path, peer: EventStore) -> None:
    """Observe the next cycle and query the live metrics listener before orderly stop."""
    state = tmp_path / "state"
    daemon = _daemon(peer, state, interval=0.05)
    async with asyncio.TaskGroup() as group:
        writer = group.create_task(
            run_daemon(daemon, str(state), once=False, metrics_bind="127.0.0.1:0")
        )
        async with asyncio.timeout(10):
            while read_status(state) is None:
                await asyncio.sleep(0.01)
            peer.append("ledger_task", {"task_id": "second", "status": "open"})
            while daemon.status().peers[0].cursor < 2:
                await asyncio.sleep(0.01)
            address = daemon.metrics_address
            assert address is not None and address[0] == "127.0.0.1"
            reader, client = await asyncio.open_connection(*address)
            try:
                client.write(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
                await client.drain()
                response = await reader.read()
                assert b'synapse_fleet_peer_cursor{peer_id="hub-b"} 2' in response
            finally:
                client.close()
                await client.wait_closed()
            assert callable(signal.getsignal(signal.SIGINT))
            signal.raise_signal(signal.SIGINT)
            await writer
    assert daemon.metrics_address is None
    assert PeerJournal(state).cursor("hub-b") == 2


async def test_startup_failure_restores_signal_handlers(tmp_path: Path, peer: EventStore) -> None:
    """A rejected metrics address must leave the embedding process in control."""
    state = tmp_path / "state"
    before = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    with pytest.raises(ValueError, match="HOST:PORT"):
        await run_daemon(_daemon(peer, state), str(state), once=True, metrics_bind="invalid")
    assert {s: signal.getsignal(s) for s in before} == before
    assert read_status(state) is None


async def test_cancellation_releases_signal_ownership(tmp_path: Path, peer: EventStore) -> None:
    """A second CLI runner cannot steal handlers or outlive the first runner's cancellation."""
    state = tmp_path / "active"
    second = tmp_path / "second"
    original = signal.getsignal(signal.SIGINT)
    async with asyncio.TaskGroup() as group:
        writer = group.create_task(run_daemon(_daemon(peer, state), str(state), once=False))
        async with asyncio.timeout(10):
            while read_status(state) is None:
                await asyncio.sleep(0.01)
            installed = signal.getsignal(signal.SIGINT)
            assert installed is not original
            with pytest.raises(ValueError, match="already owns"):
                await run_daemon(_daemon(peer, second), str(second), once=True)
            assert signal.getsignal(signal.SIGINT) is installed
            assert read_status(second) is None
            writer.cancel()
    assert writer.cancelled()
    assert signal.getsignal(signal.SIGINT) is original
    await run_daemon(_daemon(peer, state), str(state), once=True)
    assert PeerJournal(state).cursor("hub-b") == 1
