# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — stateful property test of the sync daemon's peer schedule
"""Drive the sync daemon through publishing, outages, time and restarts.

Hypothesis chooses the sequence for two peers: a peer publishes events, its
link breaks or mends, time passes, the daemon runs a cycle (also exactly at a
peer's due time), or the process restarts and runs its first cycle through the
real ``run`` loop. After every
step the daemon must agree with a plain model of its schedule:

- the mirror holds exactly the events published before the peer's last success;
- the consecutive and earlier failure counts follow every outcome and restart;
- the next attempt is the poll interval after a success, or the exponential
  backoff after a failure;
- the next cycle delay is the time to the earliest due peer.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import TemporaryDirectory

from hypothesis import HealthCheck, settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule, run_state_machine_as_test
from synapse_channel.core.persistence import StoredEvent

from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import BackoffPolicy, PeerLink, SyncDaemon
from synapse_fleet.sync_status import write_status

PEERS = ("hub-b", "hub-c")
POLL = 5.0
BACKOFF = BackoffPolicy(initial=1.0, factor=2.0, maximum=60.0)
_peers = st.sampled_from(PEERS)


class _Clock:
    def __init__(self) -> None:
        self.now = 10_000.0

    def __call__(self) -> float:
        return self.now


@dataclass
class _Peer:
    """A scripted peer hub and the model of the daemon's view of it."""

    served: list[StoredEvent] = field(default_factory=list)
    broken: bool = False
    mirrored: int = 0
    failures: int = 0
    earlier: int = 0
    due: float | None = None
    next_attempt: float | None = None
    last_success: float | None = None

    async def fetch(self, after_seq: int) -> list[StoredEvent]:
        if self.broken:
            raise ConnectionError("peer unreachable")
        return [event for event in self.served if event.seq > after_seq]


class SyncSchedule(RuleBasedStateMachine):
    """The daemon's mirror, failure counts and schedule follow the model."""

    def __init__(self) -> None:
        super().__init__()
        self._directory = TemporaryDirectory()
        self.state = Path(self._directory.name) / "state"
        self.clock = _Clock()
        self.peers = {peer: _Peer() for peer in PEERS}
        self.loop = asyncio.new_event_loop()
        self.daemon = self._start(PeerJournal(self.state))

    def teardown(self) -> None:
        self.loop.close()
        self._directory.cleanup()

    def _start(self, journal: PeerJournal) -> SyncDaemon:
        self.journal = journal
        return SyncDaemon(
            local_id="fleet-a",
            links=[PeerLink(peer_id=peer, uri=f"ws://{peer}:8876") for peer in PEERS],
            journal=journal,
            fetcher_factory=lambda link: self.peers[link.peer_id].fetch,
            backoff=BACKOFF,
            clock=self.clock,
            elapsed_clock=self.clock,
        )

    def _expect_cycle(self) -> None:
        now = self.clock.now
        for peer in self.peers.values():
            if peer.due is not None and now < peer.due:
                continue
            if peer.broken:
                peer.failures += 1
                delay = BACKOFF.delay(peer.failures)
                peer.due = peer.next_attempt = now + delay
            else:
                peer.earlier += peer.failures
                peer.failures = 0
                peer.mirrored = len(peer.served)
                peer.last_success = now
                peer.due = peer.next_attempt = now + POLL

    @rule(peer=_peers, steps=st.lists(st.integers(1, 9), min_size=1, max_size=4))
    def publish(self, peer: str, steps: list[int]) -> None:
        served = self.peers[peer].served
        seq = served[-1].seq if served else 0
        for step in steps:
            seq += step
            served.append(StoredEvent(seq=seq, ts=1000.0 + seq, kind="task_update", payload={}))

    @rule(peer=_peers, broken=st.booleans())
    def set_the_link(self, peer: str, broken: bool) -> None:
        self.peers[peer].broken = broken

    @rule(seconds=st.sampled_from([0.0, 0.5, 1.0, 2.0, 4.0, POLL, 30.0, 61.0]))
    def wait(self, seconds: float) -> None:
        self.clock.now += seconds

    @rule()
    def cycle(self) -> None:
        self.loop.run_until_complete(self.daemon.run_cycle())
        write_status(self.state, self.daemon.status())
        self._expect_cycle()

    @rule(peer=_peers, broken=st.booleans())
    def cycle_exactly_when_due(self, peer: str, broken: bool) -> None:
        """Set the link, move the clock to the peer's due time and run a cycle there.

        Outages followed by recoveries, and cycles at the exact due instant, are
        where the failure accounting and the due comparison can be off by one.
        """
        model = self.peers[peer]
        model.broken = broken
        if model.due is not None:
            self.clock.now = max(self.clock.now, model.due)
        self.cycle()

    @rule()
    def restart(self) -> None:
        """A new process restores the last status and runs one cycle through ``run``."""
        self.daemon = self._start(PeerJournal(self.state, create=False))

        async def no_sleep(_delay: float) -> None:
            raise AssertionError("one cycle stops before sleeping")

        self.loop.run_until_complete(
            self.daemon.run(state_dir=str(self.state), stop=lambda: True, sleeper=no_sleep)
        )
        for peer in self.peers.values():
            peer.earlier += peer.failures
            peer.failures = 0
            peer.due = peer.next_attempt = None
        self._expect_cycle()

    @invariant()
    def the_daemon_follows_the_model(self) -> None:
        rows = {row.peer_id: row for row in self.daemon.status().peers}
        for name, peer in self.peers.items():
            mirrored = peer.served[: peer.mirrored]
            last = mirrored[-1].seq if mirrored else 0
            assert self.journal.read_events(name, recover=False) == mirrored
            row = rows[name]
            assert row.cursor == last
            assert (row.consecutive_failures, row.earlier_failures) == (
                peer.failures,
                peer.earlier,
            )
            assert row.next_attempt_at == peer.next_attempt
            assert row.last_success_at == peer.last_success
        due = [peer.due for peer in self.peers.values() if peer.due is not None]
        expected = max(0.0, min(due) - self.clock.now) if due else 0.0
        assert self.daemon.next_cycle_delay() == expected


def test_sync_schedule() -> None:
    # A plain function, not the generated unittest TestCase: its JUnit record names this
    # module, which the CI shard seal requires, rather than hypothesis/stateful.py.
    run_state_machine_as_test(
        SyncSchedule,
        settings=settings(
            max_examples=25,
            stateful_step_count=20,
            database=None,
            deadline=None,
            suppress_health_check=[HealthCheck.too_slow],
        ),
    )
