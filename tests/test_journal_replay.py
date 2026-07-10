# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for checkpoint-seeded journal replay
"""Seeded cursors, late suffix ordering, deduplication, and Core-fold parity."""

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_fold import fold_observed_state
from synapse_channel.core.multihub_merge import HubEvent, merge_event_logs
from synapse_channel.core.persistence import StoredEvent

from synapse_fleet.journal_checkpoint import CheckpointPeer, JournalCheckpoint
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_replay import JournalReplayFollower


def _peer(cursor):
    return CheckpointPeer(cursor, 0, None, 0, None)


def _checkpoint():
    events = [
        HubEvent("hub-a", 1, 10.0, EventKind.LEDGER_TASK, {"task_id": "t", "status": "open"}),
        HubEvent("hub-b", 1, 20.0, EventKind.LEDGER_TASK, {"task_id": "t", "status": "done"}),
        HubEvent("hub-a", 2, 30.0, EventKind.CLAIM, {"task_id": "t", "owner": "alice"}),
        HubEvent("hub-b", 2, 40.0, EventKind.RELEASE, {"task_id": "t"}),
    ]
    return JournalCheckpoint.create(
        created_at=50.0,
        peers={"hub-a": _peer(2), "hub-b": _peer(2)},
        events=events,
    ), events


async def test_checkpoint_seed_fetches_only_suffix_and_matches_full_core_fold():
    checkpoint, prefix = _checkpoint()
    follower = JournalReplayFollower.from_checkpoint(checkpoint)
    requested = []
    suffix = [
        StoredEvent(
            seq=3,
            ts=15.0,
            kind=EventKind.LEDGER_TASK,
            payload={"task_id": "t", "status": "middle"},
        ),
        StoredEvent(
            seq=4,
            ts=35.0,
            kind=EventKind.CLAIM,
            payload={"task_id": "t", "owner": "late"},
        ),
    ]

    async def fetch(after_seq):
        requested.append(after_seq)
        return suffix

    observed = await follower.poll("hub-a", fetch)

    full = fold_observed_state(
        merge_event_logs(
            prefix,
            [HubEvent.from_stored("hub-a", event) for event in suffix],
        )
    )
    assert requested == [2]
    assert observed.to_dict() == full.to_dict()
    assert observed.board["t"]["status"] == "done"
    assert observed.observed_claims == {}
    assert follower.cursor("hub-a") == 4
    assert follower.peers() == ("hub-a", "hub-b")


async def test_empty_follower_tracks_a_peer_even_when_fetch_is_empty():
    follower = JournalReplayFollower.from_checkpoint(None)

    async def fetch(after_seq):
        assert after_seq == 0
        return []

    assert (await follower.poll("hub-a", fetch)).to_dict() == {
        "board": {},
        "progress": [],
        "observed_claims": {},
    }
    assert follower.cursor("missing") == 0
    assert follower.peers() == ("hub-a",)


async def test_duplicate_identity_keeps_the_checkpoint_anchor_content():
    checkpoint, _prefix = _checkpoint()
    follower = JournalReplayFollower.from_checkpoint(checkpoint)

    async def fetch(_after_seq):
        return [
            StoredEvent(
                seq=1,
                ts=20.0,
                kind=EventKind.LEDGER_TASK,
                payload={"task_id": "t", "status": "tampered"},
            )
        ]

    observed = await follower.poll("hub-b", fetch)
    assert observed.board["t"]["status"] == "done"
    assert follower.cursor("hub-b") == 2


@pytest.mark.parametrize(
    "cursors",
    [
        {"": 0},
        {"hub-a": True},
        {"hub-a": -1},
        {"hub-a": 1.5},
    ],
)
def test_replay_rejects_invalid_seed_cursors(cursors):
    with pytest.raises(JournalIntegrityError, match="cursors"):
        JournalReplayFollower(cursors)


def test_replay_rejects_reordered_duplicate_and_excessive_anchors():
    checkpoint, _prefix = _checkpoint()
    with pytest.raises(JournalIntegrityError, match="duplicate or reorder"):
        JournalReplayFollower(
            {"hub-a": 2, "hub-b": 2},
            tuple(reversed(checkpoint.anchors)),
        )
    with pytest.raises(JournalIntegrityError, match="duplicate or reorder"):
        JournalReplayFollower(
            {"hub-a": 2, "hub-b": 2},
            (*checkpoint.anchors, checkpoint.anchors[-1]),
        )
    excessive = HubEvent(
        "hub-a",
        3,
        60.0,
        EventKind.LEDGER_PROGRESS,
        {"task_id": "t"},
    )
    with pytest.raises(JournalIntegrityError, match="exceeds"):
        JournalReplayFollower({"hub-a": 2}, (excessive,))
