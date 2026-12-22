# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real two-peer scheduling acceptance
"""Advance a live healthy hub while a second real socket peer times out."""

import asyncio
import socket
import time

import pytest
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.multihub_transport import network_fetcher
from synapse_channel.core.persistence import EventStore

from hang_guard import HANG_GUARD_SECONDS
from multihub_serving_test_support import (
    injected_serving_policy,
    write_multihub_test_material,
)
from synapse_fleet.peer_drain import DrainBudget
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon


def _free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


async def _wait_for_listener(port):
    deadline = time.monotonic() + HANG_GUARD_SECONDS
    while time.monotonic() < deadline:
        try:
            _reader, writer = await asyncio.open_connection("127.0.0.1", port)
        except OSError:
            await asyncio.sleep(0.01)
        else:
            writer.close()
            await writer.wait_closed()
            return
    pytest.fail(f"listener on port {port} did not become ready")


async def test_live_healthy_peer_advances_while_another_peer_times_out(tmp_path):
    healthy_port = _free_port()
    healthy_store = EventStore(tmp_path / "healthy.db")
    serving = write_multihub_test_material(
        tmp_path,
        hub_id="healthy",
        senders=("fleet-a",),
    )
    healthy_hub = SynapseHub(
        hub_id="healthy",
        journal=healthy_store,
        multihub_serving_policy=injected_serving_policy(serving),
    )
    healthy_store.append("task_update", {"task_id": "live"})
    healthy_task = asyncio.create_task(healthy_hub.serve("127.0.0.1", healthy_port))

    held_writers: set[asyncio.StreamWriter] = set()

    async def hold_connection(reader, writer):
        held_writers.add(writer)
        try:
            while await reader.read(4096):
                pass
        finally:
            held_writers.discard(writer)
            writer.close()
            await writer.wait_closed()

    hung_server = await asyncio.start_server(hold_connection, "127.0.0.1", 0)
    hung_port = hung_server.sockets[0].getsockname()[1]
    try:
        await _wait_for_listener(healthy_port)
        links = [
            PeerLink(peer_id="healthy", uri=f"ws://127.0.0.1:{healthy_port}"),
            PeerLink(peer_id="hung", uri=f"ws://127.0.0.1:{hung_port}"),
        ]
        daemon = SyncDaemon(
            local_id="fleet-a",
            links=links,
            journal=PeerJournal(tmp_path / "state"),
            fetcher_factory=lambda link: network_fetcher(
                link.uri,
                local_id="fleet-a",
                limit=link.batch_limit,
            ),
            drain_budget=DrainBudget(max_pages=4, max_events=100, max_seconds=1.0),
            max_concurrency=2,
        )

        started_at = time.monotonic()
        status = await daemon.run_cycle()
        elapsed = time.monotonic() - started_at
    finally:
        hung_server.close()
        await hung_server.wait_closed()
        for writer in tuple(held_writers):
            writer.close()
            await writer.wait_closed()
        healthy_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await healthy_task
        healthy_store.close()

    healthy, hung = status.peers
    assert elapsed < 2.0
    assert healthy.peer_id == "healthy"
    assert healthy.cursor == 1
    assert healthy.caught_up is True
    assert healthy.consecutive_failures == 0
    assert hung.peer_id == "hung"
    assert hung.cursor == 0
    assert hung.caught_up is False
    assert hung.budget_exhausted_reason == "wall_time"
    assert hung.last_cycle_pages == hung.last_cycle_events == 0
    assert hung.last_success_at is None, "a peer that never answered was not polled successfully"
    assert hung.consecutive_failures == 1
    assert hung.last_error == "no peer response within 1s (wall_time)"
    assert hung.next_attempt_at is not None and hung.next_attempt_at > healthy.last_success_at
