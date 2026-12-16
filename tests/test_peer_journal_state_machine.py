# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — stateful property test of the peer journal lifecycle
"""Drive two peer mirrors through every lifecycle step in any order.

Hypothesis chooses the sequence: batches (empty ones included), stale batches
that must be refused, forced seals of the active suffix, global checkpoints and
restarts from disk. After every step the journal must equal a plain model:
the same events in order, a cursor at the last sequence, and a healthy report.
The real filesystem, writer lease, codec and segment chain are used throughout.
"""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from hypothesis import HealthCheck, settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    invariant,
    precondition,
    rule,
    run_state_machine_as_test,
)
from synapse_channel.federation_api.models import JournalInstance, StoredEvent

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.peer_journal import PeerJournal

PEERS = ("hub-a", "hub-b")
INSTANCES = {peer: JournalInstance(instance=peer[-1] * 32, floor=0) for peer in PEERS}
_peers = st.sampled_from(PEERS)


def _event(seq: int, label: str) -> StoredEvent:
    return StoredEvent(
        seq=seq,
        ts=1000.0 + seq / 8,
        kind="task_update",
        payload={"label": label, "progress": [seq, None, True]},
    )


class PeerJournalLifecycle(RuleBasedStateMachine):
    """The mirror of each peer equals the batches it accepted, whatever happened between."""

    def __init__(self) -> None:
        super().__init__()
        self._directory = TemporaryDirectory()
        self.state = Path(self._directory.name) / "mirror"
        self.policy = JournalPolicy(segment_max_events=3)
        self.journal = PeerJournal(self.state, policy=self.policy)
        self.model: dict[str, list[StoredEvent]] = {peer: [] for peer in PEERS}
        self.bound: set[str] = set()

    def teardown(self) -> None:
        self._directory.cleanup()

    def _tail(self, peer: str) -> int:
        return self.model[peer][-1].seq if self.model[peer] else 0

    @rule(
        peer=_peers,
        steps=st.lists(st.integers(min_value=1, max_value=50), max_size=4),
        label=st.text(max_size=12),
    )
    def append(self, peer: str, steps: list[int], label: str) -> None:
        events: list[StoredEvent] = []
        seq = self._tail(peer)
        for step in steps:
            seq += step
            events.append(_event(seq, label))
        with self.journal.writer_lock("mirror"):
            tail = self.journal.append_events(
                peer, events, journal_instance=INSTANCES[peer], verify_journal_instance=True
            )
        self.model[peer].extend(events)
        self.bound.add(peer)
        assert tail == self._tail(peer)

    @precondition(lambda machine: any(machine.model.values()))
    @rule(data=st.data())
    def a_stale_batch_is_refused(self, data: st.DataObject) -> None:
        peer = data.draw(st.sampled_from([peer for peer in PEERS if self.model[peer]]))
        stale = data.draw(st.integers(min_value=1, max_value=self._tail(peer)))
        with self.journal.writer_lock("mirror"), pytest.raises(JournalIntegrityError):
            self.journal.append_events(
                peer,
                [_event(stale, "stale")],
                journal_instance=INSTANCES[peer],
                verify_journal_instance=True,
            )

    @precondition(lambda machine: bool(machine.bound))
    @rule(data=st.data())
    def seal_the_active_suffix(self, data: st.DataObject) -> None:
        peer = data.draw(st.sampled_from(sorted(self.bound)))
        if not self.journal.segment_state(peer).active_events:
            return
        with self.journal.writer_lock("mirror"):
            state = self.journal.seal_active(peer, force=True)
        assert state.active_events == ()

    @precondition(lambda machine: bool(machine.bound))
    @rule()
    def checkpoint(self) -> None:
        with self.journal.writer_lock("mirror"):
            self.journal.create_checkpoint(clock=lambda: 2_000_000.0)

    @rule()
    def restart(self) -> None:
        self.journal = PeerJournal(self.state, policy=self.policy, create=False)

    @invariant()
    def the_mirror_equals_the_accepted_batches(self) -> None:
        assert sorted(self.journal.peers()) == sorted(self.bound)
        for peer in self.bound:
            assert self.journal.read_events(peer, recover=False) == self.model[peer]
            assert self.journal.cursor(peer) == self._tail(peer)
            report = self.journal.inspect_readonly(peer)
            assert report.status == "healthy", report.detail
            assert report.event_count == len(self.model[peer])
            assert report.tail == report.cursor == self._tail(peer)


def test_peer_journal_lifecycle() -> None:
    # A plain function, not the generated unittest TestCase: its JUnit record names this
    # module, which the CI shard seal requires, rather than hypothesis/stateful.py.
    run_state_machine_as_test(
        PeerJournalLifecycle,
        settings=settings(
            max_examples=20,
            stateful_step_count=20,
            database=None,
            deadline=None,
            suppress_health_check=[HealthCheck.too_slow],
        ),
    )
