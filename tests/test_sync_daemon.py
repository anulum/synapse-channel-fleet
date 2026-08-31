# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the durable sync daemon
"""Drain, restart-resume, writer locking, and the real-EventStore contract."""

import asyncio

import pytest
from synapse_channel.core.multihub_follower import store_fetcher
from synapse_channel.core.persistence import EventStore, StoredEvent
from synapse_channel.core.protocol import negotiate_protocol_version

from journal_test_support import cursor_path
from synapse_fleet import sync_daemon
from synapse_fleet.peer_journal import JournalIntegrityError, JournalLockError, PeerJournal
from synapse_fleet.sync_daemon import BackoffPolicy, PeerLink, SyncDaemon
from synapse_fleet.sync_status import read_status


def _event(seq, **payload):
    return StoredEvent(seq=seq, ts=1000.0 + seq, kind="task_update", payload=payload or {"n": seq})


class ScriptedPeer:
    """Fake peer: serves a fixed log page by page, records cursors seen."""

    def __init__(self, events, fail_times=0):
        self.events = list(events)
        self.calls = []
        self.fail_times = fail_times

    def fetcher(self, link):
        async def fetch(after_seq):
            self.calls.append(after_seq)
            if self.fail_times > 0:
                self.fail_times -= 1
                raise ConnectionError("peer unreachable")
            fresh = [e for e in self.events if e.seq > after_seq]
            return fresh[: link.batch_limit]

        return fetch


class FakeClock:
    def __init__(self, start=10_000.0):
        self.now = start

    def __call__(self):
        return self.now


def _daemon(tmp_path, peer, *, batch_limit=500, clock=None, backoff=None):
    link = PeerLink(peer_id="hub-b", uri="ws://peer:8876", batch_limit=batch_limit)
    journal = PeerJournal(tmp_path / "state")
    timer = clock or FakeClock()
    daemon = SyncDaemon(
        local_id="fleet-a",
        links=[link],
        journal=journal,
        fetcher_factory=peer.fetcher,
        clock=timer,
        elapsed_clock=timer,
        backoff=backoff,
    )
    return daemon, journal, link


async def test_single_cycle_mirrors_peer_log(tmp_path):
    peer = ScriptedPeer([_event(1), _event(2), _event(3)])
    daemon, journal, _ = _daemon(tmp_path, peer)
    snapshot = await daemon.run_cycle()
    assert journal.cursor("hub-b") == 3
    assert [e.seq for e in journal.read_events("hub-b")] == [1, 2, 3]
    assert snapshot.peers[0].cursor == 3
    assert snapshot.peers[0].consecutive_failures == 0
    assert snapshot.peers[0].last_success_at is not None
    assert snapshot.peers[0].next_attempt_at == 10_005.0
    assert snapshot.peers[0].caught_up is True
    assert snapshot.peers[0].last_cycle_events == 3


async def test_bounded_batches_drain_page_by_page(tmp_path):
    peer = ScriptedPeer([_event(i) for i in range(1, 8)])
    daemon, journal, _ = _daemon(tmp_path, peer, batch_limit=3)
    await daemon.run_cycle()
    assert journal.cursor("hub-b") == 7
    assert peer.calls == [0, 3, 6], "drain stops on the first short page"


async def test_restart_resumes_past_persisted_cursor(tmp_path):
    peer = ScriptedPeer([_event(1), _event(2)])
    daemon, journal, _ = _daemon(tmp_path, peer)
    await daemon.run_cycle()
    assert journal.cursor("hub-b") == 2

    peer.events.extend([_event(3), _event(4)])
    peer.calls.clear()
    restarted, journal2, _ = _daemon(tmp_path, peer)
    await restarted.replay()
    await restarted.run_cycle()
    assert peer.calls[0] == 2, "network polling must resume past the mirror"
    assert journal2.cursor("hub-b") == 4
    assert [e.seq for e in journal2.read_events("hub-b")] == [1, 2, 3, 4]


async def test_failure_keeps_cursor_and_schedules_backoff(tmp_path):
    clock = FakeClock()
    peer = ScriptedPeer([_event(1)], fail_times=1)
    daemon, journal, _ = _daemon(
        tmp_path, peer, clock=clock, backoff=BackoffPolicy(initial=7.0, factor=3.0, maximum=60.0)
    )
    snapshot = await daemon.run_cycle()
    state = snapshot.peers[0]
    assert journal.cursor("hub-b") == 0
    assert state.consecutive_failures == 1
    assert "ConnectionError" in state.last_error
    assert state.next_attempt_at == clock.now + 7.0


async def test_backoff_skips_peer_until_due_then_recovers(tmp_path):
    clock = FakeClock()
    peer = ScriptedPeer([_event(1)], fail_times=1)
    daemon, journal, _ = _daemon(
        tmp_path, peer, clock=clock, backoff=BackoffPolicy(initial=5.0, factor=2.0, maximum=60.0)
    )
    await daemon.run_cycle()
    calls_after_failure = len(peer.calls)
    await daemon.run_cycle()
    assert len(peer.calls) == calls_after_failure, "peer must be skipped while backing off"
    clock.now += 6.0
    snapshot = await daemon.run_cycle()
    assert journal.cursor("hub-b") == 1
    assert snapshot.peers[0].consecutive_failures == 0
    assert snapshot.peers[0].last_error is None
    assert snapshot.peers[0].next_attempt_at == clock.now + 5.0


async def test_consecutive_failures_escalate_delay(tmp_path):
    clock = FakeClock()
    peer = ScriptedPeer([_event(1)], fail_times=2)
    daemon, _, _ = _daemon(
        tmp_path, peer, clock=clock, backoff=BackoffPolicy(initial=2.0, factor=2.0, maximum=60.0)
    )
    first = await daemon.run_cycle()
    assert first.peers[0].next_attempt_at == clock.now + 2.0
    clock.now += 3.0
    second = await daemon.run_cycle()
    assert second.peers[0].consecutive_failures == 2
    assert second.peers[0].next_attempt_at == clock.now + 4.0


async def test_run_writes_status_and_stops(tmp_path):
    peer = ScriptedPeer([_event(1)])
    daemon, _, _ = _daemon(tmp_path, peer)
    sleeps = []

    async def sleeper(delay):
        sleeps.append(delay)

    await daemon.run(state_dir=str(tmp_path / "state"), stop=lambda: True, sleeper=sleeper)
    snapshot = read_status(tmp_path / "state")
    assert snapshot is not None
    assert snapshot["peers"][0]["cursor"] == 1
    assert sleeps == [], "stop() true after first cycle must not sleep"


async def test_run_loops_and_sleeps_between_cycles(tmp_path):
    peer = ScriptedPeer([_event(1)])
    link = PeerLink(peer_id="hub-b", uri="ws://peer:8876", poll_interval=4.0)
    clock = FakeClock()
    daemon = SyncDaemon(
        local_id="fleet-a",
        links=[link],
        journal=PeerJournal(tmp_path / "state"),
        fetcher_factory=peer.fetcher,
        clock=clock,
        elapsed_clock=clock,
    )
    assert daemon.next_cycle_delay() == 0.0
    sleeps = []
    calls = {"n": 0}

    async def sleeper(delay):
        sleeps.append(delay)

    def stop():
        calls["n"] += 1
        return calls["n"] >= 2

    await daemon.run(state_dir=str(tmp_path / "state"), stop=stop, sleeper=sleeper)
    assert sleeps == [4.0], "one sleep of the shortest interval between the two cycles"


async def test_run_holds_writer_lock_until_cancellation_then_releases_it(tmp_path):
    state = tmp_path / "state"
    peer_store = EventStore(tmp_path / "peer.db")
    link = PeerLink(peer_id="hub-b", uri="ws://peer:8876")

    def build_daemon(local_id):
        return SyncDaemon(
            local_id=local_id,
            links=[link],
            journal=PeerJournal(state),
            fetcher_factory=lambda _link: store_fetcher(peer_store),
            clock=FakeClock(),
        )

    sleeping = asyncio.Event()

    async def hold_cycle(_delay):
        sleeping.set()
        await asyncio.Event().wait()

    first_task = asyncio.create_task(
        build_daemon("fleet-first").run(
            state_dir=str(state),
            stop=lambda: False,
            sleeper=hold_cycle,
        )
    )
    try:
        await asyncio.wait_for(sleeping.wait(), timeout=5.0)
        with pytest.raises(JournalLockError, match="live writer.*fleet-first"):
            await build_daemon("fleet-second").run(
                state_dir=str(state),
                stop=lambda: True,
                sleeper=asyncio.sleep,
            )
    finally:
        first_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first_task

    await build_daemon("fleet-replacement").run(
        state_dir=str(state),
        stop=lambda: True,
        sleeper=asyncio.sleep,
    )
    peer_store.close()


async def test_run_refuses_cursor_mismatch_before_polling_or_status_write(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [_event(1), _event(2)])
    cursor_path(state).write_text("1", encoding="ascii")
    peer_store = EventStore(tmp_path / "peer.db")
    peer_store.append("task_update", {"source": "peer"})
    link = PeerLink(peer_id="hub-b", uri="ws://peer:8876")
    daemon = SyncDaemon(
        local_id="fleet-a",
        links=[link],
        journal=journal,
        fetcher_factory=lambda _link: store_fetcher(peer_store),
        clock=FakeClock(),
    )
    try:
        with pytest.raises(JournalIntegrityError, match="behind"):
            await daemon.run(
                state_dir=str(state),
                stop=lambda: True,
                sleeper=asyncio.sleep,
            )
    finally:
        peer_store.close()

    assert not (state / "status.json").exists()


async def test_real_eventstore_contract(tmp_path):
    store = EventStore(tmp_path / "peer.db")
    for index in range(1, 6):
        store.append("task_update", {"task": f"t{index}"})
    link = PeerLink(peer_id="hub-b", uri="ws://peer:8876", batch_limit=2)
    journal = PeerJournal(tmp_path / "state")
    stored_fetch = store_fetcher(store)

    def fetcher_factory(configured_link):
        async def fetch(after_seq):
            return list(await stored_fetch(after_seq))[: configured_link.batch_limit]

        return fetch

    daemon = SyncDaemon(
        local_id="fleet-a",
        links=[link],
        journal=journal,
        fetcher_factory=fetcher_factory,
        clock=FakeClock(),
    )
    await daemon.run_cycle()
    mirrored = journal.read_events("hub-b")
    assert [e.seq for e in mirrored] == [1, 2, 3, 4, 5]
    assert mirrored[0].payload == {"task": "t1"}
    store.close()


def test_duplicate_peer_ids_are_rejected(tmp_path):
    link = PeerLink(peer_id="hub-b", uri="ws://peer:8876")
    with pytest.raises(ValueError, match="duplicate peer ids"):
        SyncDaemon(
            local_id="fleet-a",
            links=[link, link],
            journal=PeerJournal(tmp_path / "state"),
            fetcher_factory=lambda _l: None,
        )


def test_empty_links_are_rejected(tmp_path):
    with pytest.raises(ValueError, match="links must not be empty"):
        SyncDaemon(
            local_id="fleet-a",
            links=[],
            journal=PeerJournal(tmp_path / "state"),
            fetcher_factory=lambda _l: None,
        )


@pytest.mark.parametrize(
    ("field", "value", "match"),
    [
        ("uri", "http://peer", "ws:// or wss://"),
        ("batch_limit", 0, "batch_limit"),
        ("batch_limit", True, "batch_limit"),
        ("batch_limit", 10001, "batch_limit"),
        ("poll_interval", 0.0, "poll_interval"),
        ("poll_interval", float("nan"), "poll_interval"),
        ("poll_interval", True, "poll_interval"),
    ],
)
def test_invalid_links_are_rejected(field, value, match):
    kwargs = {"peer_id": "hub-b", "uri": "ws://peer:8876"}
    kwargs[field] = value
    with pytest.raises(ValueError, match=match):
        PeerLink(**kwargs)


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"initial": 0.0}, "initial"),
        ({"initial": float("nan")}, "initial"),
        ({"initial": True}, "initial"),
        ({"factor": 0.5}, "factor"),
        ({"factor": float("inf")}, "factor"),
        ({"factor": True}, "factor"),
        ({"initial": 10.0, "maximum": 5.0}, "maximum"),
        ({"maximum": float("inf")}, "maximum"),
        ({"maximum": True}, "maximum"),
    ],
)
def test_invalid_backoff_policies_are_rejected(kwargs, match):
    with pytest.raises(ValueError, match=match):
        BackoffPolicy(**kwargs)


def test_backoff_delay_sequence_and_validation():
    policy = BackoffPolicy(initial=1.0, factor=2.0, maximum=8.0)
    assert [policy.delay(n) for n in range(1, 6)] == [1.0, 2.0, 4.0, 8.0, 8.0]
    assert policy.delay(10_000) == 8.0
    with pytest.raises(ValueError, match="consecutive_failures"):
        policy.delay(0)
    with pytest.raises(ValueError, match="consecutive_failures"):
        policy.delay(True)


class SkewedFetch:
    """Fetcher object mirroring the core transport's clock-skew attribute."""

    def __init__(self, events, skew):
        self.events = list(events)
        self.last_clock_skew = skew

    async def __call__(self, after_seq):
        return [e for e in self.events if e.seq > after_seq]


class NegotiatedPeer:
    """Scripted peer carrying Core's authoritative negotiation result."""

    def __init__(self, peer_version):
        self.last_protocol_negotiation = negotiate_protocol_version(peer_version)
        self.fail = False

    def fetcher(self, _link):
        return self

    async def __call__(self, _after_seq):
        if self.fail:
            raise ConnectionError("peer unreachable")
        return []


@pytest.mark.parametrize(
    ("peer_version", "effective_version", "warning_fragment"),
    [
        (2, 2, None),
        (None, 1, "did not advertise"),
        (1, 1, "older than local"),
        (3, 2, "newer than local"),
    ],
)
async def test_run_cycle_records_core_wire_negotiation(
    tmp_path, peer_version, effective_version, warning_fragment
):
    peer = NegotiatedPeer(peer_version)
    daemon, _journal, _link = _daemon(tmp_path, peer)

    status = await daemon.run_cycle()

    observation = status.peers[0].wire_compatibility
    assert observation is not None
    assert observation.local_version == 2
    assert observation.peer_version == peer_version
    assert observation.effective_version == effective_version
    if warning_fragment is None:
        assert observation.warning is None
    else:
        assert warning_fragment in observation.warning
    assert observation.observed_at == status.peers[0].last_success_at


async def test_a_failed_poll_keeps_the_last_wire_observation(tmp_path):
    clock = FakeClock()
    peer = NegotiatedPeer(1)
    daemon, _journal, _link = _daemon(tmp_path, peer, clock=clock)
    first = await daemon.run_cycle()
    observation = first.peers[0].wire_compatibility
    assert observation is not None

    peer.fail = True
    clock.now += 6.0
    second = await daemon.run_cycle()

    assert second.peers[0].consecutive_failures == 1
    assert second.peers[0].wire_compatibility == observation
    assert second.peers[0].wire_compatibility.age_seconds(clock.now) == 6.0


async def test_restart_failure_keeps_last_success_observations(tmp_path):
    from synapse_channel.core.clock_skew import ClockSkew

    clock = FakeClock()
    peer = NegotiatedPeer(1)
    peer.last_clock_skew = ClockSkew(
        peer_timestamp=clock.now - 1.5,
        observed_at=clock.now,
        seconds=1.5,
    )
    daemon, _journal, _link = _daemon(tmp_path, peer, clock=clock)
    await daemon.run(
        state_dir=str(tmp_path / "state"),
        stop=lambda: True,
        sleeper=asyncio.sleep,
    )
    first = read_status(tmp_path / "state")
    assert first is not None
    first_peer = first["peers"][0]

    peer.fail = True
    clock.now += 6.0
    restarted, _journal, _link = _daemon(tmp_path, peer, clock=clock)
    await restarted.run(
        state_dir=str(tmp_path / "state"),
        stop=lambda: True,
        sleeper=asyncio.sleep,
    )
    second = read_status(tmp_path / "state")
    assert second is not None
    second_peer = second["peers"][0]

    assert second_peer["cursor"] == first_peer["cursor"]
    assert second_peer["consecutive_failures"] == 1
    assert second_peer["last_success_at"] == first_peer["last_success_at"]
    assert second_peer["clock_skew_seconds"] == first_peer["clock_skew_seconds"]
    assert second_peer["wire_compatibility"] == first_peer["wire_compatibility"]


@pytest.mark.parametrize(
    "snapshot",
    [
        {"local_id": "fleet-a", "peers": {}},
        {"local_id": "fleet-a", "peers": [None]},
        {"local_id": "fleet-a", "peers": [{"peer_id": 7, "cursor": 0}]},
        {"local_id": "fleet-a", "peers": [{"peer_id": "other", "cursor": 0}]},
        {"local_id": "fleet-a", "peers": [{"peer_id": "hub-b", "cursor": "zero"}]},
        {"local_id": "fleet-a", "peers": [{"peer_id": "hub-b", "cursor": 1}]},
    ],
)
def test_restart_ignores_ineligible_observation_rows(tmp_path, monkeypatch, snapshot):
    daemon, _journal, _link = _daemon(tmp_path, ScriptedPeer([]))
    monkeypatch.setattr(sync_daemon, "read_status", lambda _state_dir: snapshot)

    daemon._restore_last_observations(str(tmp_path / "state"))

    assert daemon._states["hub-b"].last_success_at is None


def test_restart_discards_non_numeric_last_success(tmp_path, monkeypatch):
    daemon, _journal, _link = _daemon(tmp_path, ScriptedPeer([]))
    monkeypatch.setattr(
        sync_daemon,
        "read_status",
        lambda _state_dir: {
            "local_id": "fleet-a",
            "peers": [
                {
                    "peer_id": "hub-b",
                    "cursor": 0,
                    "last_success_at": "never",
                    "clock_skew_seconds": None,
                    "wire_compatibility": None,
                }
            ],
        },
    )

    daemon._restore_last_observations(str(tmp_path / "state"))

    assert daemon._states["hub-b"].last_success_at is None


async def test_replay_refuses_a_follower_cursor_that_did_not_reach_the_mirror(
    tmp_path, monkeypatch
):
    daemon, journal, _link = _daemon(tmp_path, ScriptedPeer([]))
    journal.append_events("hub-b", [_event(1)])

    class StalledFollower:
        async def poll(self, _peer_id, _fetcher):
            return None

        def cursor(self, _peer_id):
            return 0

    monkeypatch.setattr(
        sync_daemon.JournalReplayFollower,
        "from_checkpoint",
        staticmethod(lambda _checkpoint: StalledFollower()),
    )

    with pytest.raises(JournalIntegrityError, match="ended at 0, expected 1"):
        await daemon.replay()


async def test_run_cycle_records_the_transport_clock_skew(tmp_path):
    from synapse_channel.core.clock_skew import ClockSkew

    skew = ClockSkew(peer_timestamp=995.8, observed_at=1000.0, seconds=4.2)
    fetch = SkewedFetch([_event(1)], skew)
    daemon, journal, _link = _daemon(tmp_path, ScriptedPeer([]))
    daemon._fetcher_factory = lambda link: fetch

    status = await daemon.run_cycle()

    assert status.peers[0].clock_skew_seconds == 4.2
    assert journal.cursor("hub-b") == 1


async def test_a_failed_poll_keeps_the_last_measured_skew(tmp_path):
    from synapse_channel.core.clock_skew import ClockSkew

    skew = ClockSkew(peer_timestamp=999.0, observed_at=1000.0, seconds=1.0)
    fetch = SkewedFetch([_event(1)], skew)
    clock = FakeClock()
    daemon, _journal, _link = _daemon(tmp_path, ScriptedPeer([]), clock=clock)
    daemon._fetcher_factory = lambda link: fetch
    first = await daemon.run_cycle()
    assert first.peers[0].clock_skew_seconds == 1.0

    async def failing(after_seq):
        raise ConnectionError("gone")

    daemon._fetchers["hub-b"] = failing
    clock.now += 6.0
    second = await daemon.run_cycle()

    assert second.peers[0].consecutive_failures == 1
    assert second.peers[0].clock_skew_seconds == 1.0


async def test_a_fetcher_without_the_attribute_reads_as_unmeasured(tmp_path):
    daemon, _journal, _link = _daemon(tmp_path, ScriptedPeer([_event(1)]))
    status = await daemon.run_cycle()
    assert status.peers[0].clock_skew_seconds is None


async def test_real_hub_poll_measures_the_injected_clock_offset(tmp_path):
    """The daemon records a real skew when polling a live hub through the core transport."""
    import asyncio
    import socket
    import time

    from synapse_channel.core.hub import SynapseHub
    from synapse_channel.core.multihub_transport import network_fetcher
    from synapse_channel.core.persistence import EventStore

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    store = EventStore(tmp_path / "peer.db")
    hub = SynapseHub(hub_id="syn-peer", journal=store)
    serve = asyncio.create_task(hub.serve("127.0.0.1", port))
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
            except OSError:
                await asyncio.sleep(0.05)
            else:
                writer.close()
                await writer.wait_closed()
                del reader
                break

        link = PeerLink(peer_id="syn-peer", uri=f"ws://127.0.0.1:{port}")
        daemon = SyncDaemon(
            local_id="fleet-a",
            links=[link],
            journal=PeerJournal(tmp_path / "state"),
            fetcher_factory=lambda lnk: network_fetcher(
                lnk.uri,
                local_id="fleet-a",
                limit=lnk.batch_limit,
                clock=lambda: time.time() + 5.0,
            ),
        )
        status = await daemon.run_cycle()
    finally:
        serve.cancel()
        with pytest.raises(asyncio.CancelledError):
            await serve
        store.close()

    peer = status.peers[0]
    assert peer.consecutive_failures == 0
    assert peer.clock_skew_seconds is not None
    assert 3.0 < peer.clock_skew_seconds < 7.0
    assert peer.wire_compatibility is not None
    assert peer.wire_compatibility.local_version == 2
    assert peer.wire_compatibility.peer_version == 2
    assert peer.wire_compatibility.effective_version == 2
    assert peer.wire_compatibility.warning is None
    assert peer.wire_compatibility.observed_at == peer.last_success_at
