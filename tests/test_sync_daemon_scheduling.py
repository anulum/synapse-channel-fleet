# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — daemon scheduling tests
"""Prove per-peer cadence, backoff isolation, and single-flight cycles."""

import asyncio

from synapse_channel.core.persistence import StoredEvent

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import BackoffPolicy, PeerLink, SyncDaemon


def _event(seq):
    return StoredEvent(seq=seq, ts=1000.0 + seq, kind="task_update", payload={"n": seq})


class ScriptedPeer:
    """Serve one production-shaped log and record cursors."""

    def __init__(self, events, *, fail_times=0):
        self.events = list(events)
        self.calls = []
        self.fail_times = fail_times

    def fetcher(self, link):
        async def fetch(after_seq):
            self.calls.append(after_seq)
            if self.fail_times > 0:
                self.fail_times -= 1
                raise ConnectionError("peer unreachable")
            return [event for event in self.events if event.seq > after_seq][: link.batch_limit]

        return fetch


class FakeClock:
    """Deterministic wall clock for due-time assertions."""

    def __init__(self):
        self.now = 10_000.0

    def __call__(self):
        return self.now


async def test_successful_peers_follow_their_own_intervals(tmp_path):
    clock = FakeClock()
    fast_peer = ScriptedPeer([_event(1)])
    slow_peer = ScriptedPeer([_event(1)])
    links = [
        PeerLink(peer_id="fast", uri="ws://fast:8876", poll_interval=2.0),
        PeerLink(peer_id="slow", uri="ws://slow:8876", poll_interval=5.0),
    ]
    peers = {"fast": fast_peer, "slow": slow_peer}
    daemon = SyncDaemon(
        local_id="fleet-a",
        links=links,
        journal=PeerJournal(tmp_path / "state"),
        fetcher_factory=lambda link: peers[link.peer_id].fetcher(link),
        clock=clock,
        elapsed_clock=clock,
    )

    first = await daemon.run_cycle()
    assert [state.next_attempt_at for state in first.peers] == [10_002.0, 10_005.0]
    initial_calls = (len(fast_peer.calls), len(slow_peer.calls))

    clock.now += 3.0
    await daemon.run_cycle()

    assert len(fast_peer.calls) == initial_calls[0] + 1
    assert len(slow_peer.calls) == initial_calls[1]


async def test_one_peers_backoff_does_not_delay_another_peer(tmp_path):
    clock = FakeClock()
    failed_peer = ScriptedPeer([_event(1)], fail_times=1)
    healthy_peer = ScriptedPeer([_event(1)])
    links = [
        PeerLink(peer_id="failed", uri="ws://failed:8876", poll_interval=20.0),
        PeerLink(peer_id="healthy", uri="ws://healthy:8876", poll_interval=20.0),
    ]
    peers = {"failed": failed_peer, "healthy": healthy_peer}
    daemon = SyncDaemon(
        local_id="fleet-a",
        links=links,
        journal=PeerJournal(tmp_path / "state"),
        fetcher_factory=lambda link: peers[link.peer_id].fetcher(link),
        backoff=BackoffPolicy(initial=3.0, factor=2.0, maximum=12.0),
        clock=clock,
        elapsed_clock=clock,
        max_concurrency=2,
    )

    first = await daemon.run_cycle()
    failed, healthy = first.peers
    assert failed.consecutive_failures == 1
    assert failed.next_attempt_at == 10_003.0
    assert healthy.cursor == 1
    assert healthy.next_attempt_at == 10_020.0

    clock.now += 4.0
    second = await daemon.run_cycle()
    failed, healthy = second.peers
    assert failed.cursor == 1
    assert failed.consecutive_failures == 0
    assert healthy.cursor == 1
    assert len(healthy_peer.calls) == 1


async def test_wall_clock_jump_does_not_make_a_peer_due_early(tmp_path):
    wall_clock = FakeClock()
    monotonic_clock = FakeClock()
    peer = ScriptedPeer([_event(1)])
    link = PeerLink(peer_id="hub-b", uri="ws://peer:8876", poll_interval=5.0)
    daemon = SyncDaemon(
        local_id="fleet-a",
        links=[link],
        journal=PeerJournal(tmp_path / "state"),
        fetcher_factory=peer.fetcher,
        clock=wall_clock,
        elapsed_clock=monotonic_clock,
    )

    await daemon.run_cycle()
    first_calls = len(peer.calls)
    wall_clock.now += 3_600.0
    await daemon.run_cycle()
    assert len(peer.calls) == first_calls

    monotonic_clock.now += 6.0
    status = await daemon.run_cycle()
    assert len(peer.calls) == first_calls + 1
    assert status.peers[0].next_attempt_at == wall_clock.now + 5.0


async def test_concurrent_cycles_preserve_single_flight_per_peer(tmp_path):
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def fetch(_after_seq):
        nonlocal calls
        calls += 1
        entered.set()
        await release.wait()
        return []

    link = PeerLink(peer_id="hub-b", uri="ws://peer:8876")
    clock = FakeClock()
    daemon = SyncDaemon(
        local_id="fleet-a",
        links=[link],
        journal=PeerJournal(tmp_path / "state"),
        fetcher_factory=lambda _link: fetch,
        clock=clock,
        elapsed_clock=clock,
    )

    first = asyncio.create_task(daemon.run_cycle())
    await asyncio.wait_for(entered.wait(), timeout=HANG_GUARD_SECONDS)
    second = asyncio.create_task(daemon.run_cycle())
    await asyncio.sleep(0)
    release.set()
    await asyncio.gather(first, second)

    assert calls == 1
