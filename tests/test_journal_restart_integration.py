# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — live-hub restart after checkpoint retention
"""Cross real WebSocket, daemon, disk, checkpoint, prune, and observed-view boundaries."""

import asyncio
import socket
import time

import pytest
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_transport import network_fetcher
from synapse_channel.core.persistence import EventStore

from hang_guard import HANG_GUARD_SECONDS
from journal_test_support import segment_paths
from multihub_serving_test_support import (
    injected_serving_policy,
    write_multihub_test_material,
)
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_retention import prune_before_checkpoint
from synapse_fleet.observed_view import build_observed_view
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


def _daemon(state, uri, policy):
    link = PeerLink(peer_id="syn-peer", uri=uri)
    return SyncDaemon(
        local_id="fleet-a",
        links=[link],
        journal=PeerJournal(state, policy=policy),
        fetcher_factory=lambda peer: network_fetcher(
            peer.uri,
            local_id="fleet-a",
            limit=peer.batch_limit,
        ),
    )


async def test_live_hub_restart_uses_checkpoint_then_fetches_only_new_suffix(tmp_path):
    peer_store = EventStore(tmp_path / "peer.db")
    for seq, status in enumerate(("open", "running", "done"), start=1):
        peer_store.append(
            EventKind.LEDGER_TASK,
            {
                "task_id": "task",
                "status": status,
                "title": "retained",
                "created_at": 1001.0,
                "updated_at": 1000.0 + seq,
            },
            ts=1000.0 + seq,
            durable=True,
        )
    port = _free_port()
    serving = write_multihub_test_material(
        tmp_path,
        hub_id="syn-peer",
        senders=("fleet-a",),
    )
    hub = SynapseHub(
        hub_id="syn-peer",
        journal=peer_store,
        multihub_serving_policy=injected_serving_policy(serving),
    )
    server = asyncio.create_task(hub.serve("127.0.0.1", port))
    state = tmp_path / "state"
    policy = JournalPolicy(segment_max_bytes=1_000_000, segment_max_events=1)
    uri = f"ws://127.0.0.1:{port}"
    try:
        await _wait_for_listener(port)
        first = _daemon(state, uri, policy)
        initial = await first.run_cycle()
        assert initial.peers[0].cursor == 3

        journal = PeerJournal(state, policy=policy)
        checkpoint = journal.create_checkpoint(clock=lambda: 2000.0)
        report = prune_before_checkpoint(journal)[0]
        assert checkpoint.peers["syn-peer"].event_count == 3
        assert report.segments_removed == 1
        assert segment_paths(state, "syn-peer") == []

        peer_store.append(
            EventKind.LEDGER_PROGRESS,
            {
                "task_id": "task",
                "author": "fleet-a",
                "kind": "note",
                "text": "after restart",
                "posted_at": 1004.0,
            },
            ts=1004.0,
            durable=True,
        )
        restarted = _daemon(state, uri, policy)
        await restarted.replay()
        resumed = await restarted.run_cycle()
    finally:
        server.cancel()
        with pytest.raises(asyncio.CancelledError):
            await server
        peer_store.close()

    assert resumed.peers[0].cursor == 4
    replay = PeerJournal(state).replay_plan()
    assert replay.checkpoint == checkpoint
    assert [event.seq for event in replay.suffixes["syn-peer"]] == [4]
    view = await build_observed_view(state, clock=lambda: 3000.0)
    assert view.peers[0].events == 4
    assert view.tasks[0].status == "done"
    assert view.tasks[0].claimed_by is None
    assert view.progress_notes == 1
