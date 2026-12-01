# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the documented mirror rebuild from a current-version state
"""A rollback rebuild moves a version-three state aside and resyncs every peer."""

import json

from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_follower import store_fetcher
from synapse_channel.core.persistence import EventStore

from journal_test_support import manifest_path
from synapse_fleet.journal_checkpoint import CHECKPOINT_FILE_NAME, LEGACY_CHECKPOINT_FILE_NAME
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon


def _store(path):
    store = EventStore(path)
    store.append(EventKind.LEDGER_TASK, {"task_id": "t1", "status": "open", "title": "one"})
    store.append(EventKind.CLAIM, {"task_id": "t1", "owner": "alice", "status": "claimed"})
    store.append(EventKind.LEDGER_PROGRESS, {"task_id": "t1", "text": "half"})
    store.append(EventKind.RELEASE, {"task_id": "t1"})
    store.append(EventKind.LEDGER_TASK, {"task_id": "t1", "status": "done", "title": "one"})
    return store


async def _sync(state, store):
    journal = PeerJournal(state, policy=JournalPolicy(segment_max_bytes=1, segment_max_events=2))
    fetch = store_fetcher(store)

    def fetcher_factory(link):
        async def page(after_seq):
            return list(await fetch(after_seq))[: link.batch_limit]

        return page

    daemon = SyncDaemon(
        local_id="fleet-a",
        links=[PeerLink(peer_id="hub-b", uri="ws://peer:8876", batch_limit=2)],
        journal=journal,
        fetcher_factory=fetcher_factory,
        clock=lambda: 10_000.0,
    )
    await daemon.run_cycle()
    return journal


async def test_rollback_rebuild_from_a_version_three_state_resyncs_the_whole_mirror(tmp_path):
    """Moving the state aside and resyncing rebuilds an equal mirror and keeps the old one.

    This is the rebuild the CHANGELOG names for a rollback to Fleet 0.12.0, which
    cannot read a version-two manifest or the version-three checkpoint.
    """
    store = _store(tmp_path / "peer.db")
    state = tmp_path / "state"
    journal = await _sync(state, store)
    checkpoint = journal.create_checkpoint()
    original_events = journal.read_events("hub-b")
    original_plan = journal.replay_plan()
    assert json.loads(manifest_path(state, "hub-b").read_text())["manifest"]["version"] == 2
    assert (state / "checkpoint" / CHECKPOINT_FILE_NAME).is_file()
    assert not (state / "checkpoint" / LEGACY_CHECKPOINT_FILE_NAME).exists()

    archived = tmp_path / "state.before-rollback"
    state.rename(archived)
    rebuilt = await _sync(state, store)

    assert rebuilt.read_events("hub-b") == original_events
    assert rebuilt.cursor("hub-b") == journal.cursor("hub-b") == 5
    assert not (state / "checkpoint").exists()
    rebuilt_plan = rebuilt.replay_plan()
    assert rebuilt_plan.checkpoint is None
    assert [event.seq for event in rebuilt_plan.suffixes["hub-b"]] == [1, 2, 3, 4, 5]
    assert original_plan.checkpoint == checkpoint

    kept = PeerJournal(archived, create=False)
    assert kept.verified_checkpoint() == checkpoint
    assert kept.read_events("hub-b") == original_events
    store.close()
