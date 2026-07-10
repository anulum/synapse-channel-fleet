# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — bounded journal retention soak
"""Repeat real append, checkpoint, prune, restart, and observed-view cycles."""

import statistics
import time
from pathlib import Path

from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent

from journal_test_support import segment_paths
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_retention import prune_before_checkpoint
from synapse_fleet.observed_view import build_observed_view
from synapse_fleet.peer_journal import PeerJournal

_CYCLES = 24
_EVENTS_PER_CYCLE = 20
_SEGMENT_EVENTS = 5


def _disk_bytes(state: Path) -> int:
    """Return exact bytes occupied by retained regular state files."""
    return sum(path.stat().st_size for path in state.rglob("*") if path.is_file())


def _task_event(seq: int) -> StoredEvent:
    """Return one constant-state-space task snapshot with a newer value."""
    return StoredEvent(
        seq=seq,
        ts=1000.0 + seq,
        kind=EventKind.LEDGER_TASK,
        payload={
            "task_id": "bounded-task",
            "title": "bounded journal",
            "status": f"state-{seq}",
            "created_at": 1001.0,
            "updated_at": 1000.0 + seq,
        },
    )


async def test_configured_checkpoint_prune_cycles_bound_disk_and_restart_time(tmp_path):
    state = tmp_path / "state"
    policy = JournalPolicy(
        segment_max_bytes=1_000_000,
        segment_max_events=_SEGMENT_EVENTS,
    )
    journal = PeerJournal(state, policy=policy)
    disk_samples = []
    restart_seconds = []
    sequence = 0

    for cycle in range(_CYCLES):
        for _chunk in range(_EVENTS_PER_CYCLE // _SEGMENT_EVENTS):
            batch = [_task_event(sequence + offset) for offset in range(1, _SEGMENT_EVENTS + 1)]
            sequence += _SEGMENT_EVENTS
            journal.append_events("hub-b", batch)

        checkpoint = journal.create_checkpoint(clock=lambda value=float(cycle): value)
        reports = prune_before_checkpoint(journal)
        assert reports[0].segments_removed == _EVENTS_PER_CYCLE // _SEGMENT_EVENTS
        assert segment_paths(state) == []
        assert len(checkpoint.anchors) == 1
        assert checkpoint.peers["hub-b"].event_count == sequence

        started = time.perf_counter()
        restarted = PeerJournal(state, policy=policy)
        plan = restarted.replay_plan()
        view = await build_observed_view(state, clock=lambda: 5000.0)
        restart_seconds.append(time.perf_counter() - started)
        disk_samples.append(_disk_bytes(state))

        assert plan.suffixes == {"hub-b": ()}
        assert len(plan.checkpoint.anchors) == 1
        assert view.peers[0].events == sequence
        journal = restarted

    early = statistics.median(restart_seconds[:6])
    late = statistics.median(restart_seconds[-6:])
    assert max(disk_samples) < 64 * 1024
    assert max(disk_samples[-8:]) - min(disk_samples[-8:]) < 1024
    assert max(restart_seconds) < 1.0
    assert late <= early * 8.0 + 0.02
    assert view.tasks[0].status == f"state-{sequence}"
