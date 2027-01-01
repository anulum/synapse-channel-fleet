# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for checkpoint-seeded journal replay
"""Seeded cursors, late suffix ordering, content-bound equivocation, and Core-fold parity."""

from __future__ import annotations

from typing import Any, cast

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_equivocation import event_fingerprint as core_event_fingerprint
from synapse_channel.core.multihub_fold import fold_observed_state
from synapse_channel.core.multihub_merge import HubEvent, merge_event_logs
from synapse_channel.core.persistence import StoredEvent

from runtime_type_support import raises_for_invalid_argument
from synapse_fleet.journal_checkpoint import CheckpointPeer, JournalCheckpoint
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_replay import JournalReplayFollower, event_fingerprint


def _peer(cursor: int) -> CheckpointPeer:
    return CheckpointPeer(cursor, 0, None, 0, None)


def _checkpoint() -> tuple[JournalCheckpoint, list[HubEvent]]:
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


async def test_checkpoint_seed_fetches_only_suffix_and_matches_full_core_fold() -> None:
    checkpoint, prefix = _checkpoint()
    follower = JournalReplayFollower.from_checkpoint(checkpoint)
    requested: list[int] = []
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

    async def fetch(after_seq: int) -> list[StoredEvent]:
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
    assert [ev.seq for ev in follower.events_after("hub-a", 2)] == [3, 4]
    assert follower.events_after("hub-a", 4) == ()


async def test_empty_follower_tracks_a_peer_even_when_fetch_is_empty() -> None:
    follower = JournalReplayFollower.from_checkpoint(None)

    async def fetch(after_seq: int) -> list[StoredEvent]:
        assert after_seq == 0
        return []

    assert (await follower.poll("hub-a", fetch)).to_dict() == fold_observed_state(()).to_dict()
    assert follower.cursor("missing") == 0
    assert follower.peers() == ("hub-a",)


async def test_exact_duplicate_identity_is_idempotent_against_checkpoint_anchor() -> None:
    checkpoint, _prefix = _checkpoint()
    follower = JournalReplayFollower.from_checkpoint(checkpoint)

    async def fetch(_after_seq: int) -> list[StoredEvent]:
        return [
            StoredEvent(
                seq=1,
                ts=20.0,
                kind=EventKind.LEDGER_TASK,
                payload={"status": "done", "task_id": "t"},
            )
        ]

    observed = await follower.poll("hub-b", fetch)
    assert observed.board["t"]["status"] == "done"
    assert follower.cursor("hub-b") == 2


@pytest.mark.parametrize(
    "conflicting",
    [
        StoredEvent(
            seq=1,
            ts=20.0,
            kind=EventKind.LEDGER_TASK,
            payload={"task_id": "t", "status": "tampered"},
        ),
        StoredEvent(
            seq=1,
            ts=20.5,
            kind=EventKind.LEDGER_TASK,
            payload={"task_id": "t", "status": "done"},
        ),
        StoredEvent(
            seq=1,
            ts=20.0,
            kind=EventKind.TASK_UPDATE,
            payload={"task_id": "t", "status": "done"},
        ),
    ],
)
async def test_conflicting_duplicate_identity_refuses_equivocation_atomically(
    conflicting: StoredEvent,
) -> None:
    checkpoint, _prefix = _checkpoint()
    follower = JournalReplayFollower.from_checkpoint(checkpoint)
    before = follower.observed().to_dict()

    async def fetch(_after_seq: int) -> list[StoredEvent]:
        return [
            StoredEvent(
                seq=3,
                ts=60.0,
                kind=EventKind.LEDGER_TASK,
                payload={"task_id": "new", "status": "open"},
            ),
            conflicting,
        ]

    with pytest.raises(JournalIntegrityError, match="equivocated at sequence 1"):
        await follower.poll("hub-b", fetch)

    assert follower.cursor("hub-b") == 2
    assert follower.observed().to_dict() == before
    assert follower.events_after("hub-b", 2) == ()


async def test_intrabatch_equivocation_and_type_distinct_conflicts_fail_closed() -> None:
    follower = JournalReplayFollower()

    async def intra_batch(_after_seq: int) -> list[StoredEvent]:
        return [
            StoredEvent(
                seq=1, ts=10.0, kind=EventKind.LEDGER_TASK, payload={"task_id": "t", "n": 1}
            ),
            StoredEvent(
                seq=1, ts=10.0, kind=EventKind.LEDGER_TASK, payload={"task_id": "t", "n": True}
            ),
        ]

    with pytest.raises(JournalIntegrityError, match="equivocated at sequence 1"):
        await follower.poll("hub-a", intra_batch)
    assert follower.cursor("hub-a") == 0
    assert follower.peers() == ()

    async def seed_int(_after_seq: int) -> list[StoredEvent]:
        return [
            StoredEvent(
                seq=1, ts=10.0, kind=EventKind.LEDGER_TASK, payload={"task_id": "t", "n": 1}
            ),
        ]

    await follower.poll("hub-a", seed_int)

    async def float_conflict(_after_seq: int) -> list[StoredEvent]:
        return [
            StoredEvent(
                seq=1, ts=10.0, kind=EventKind.LEDGER_TASK, payload={"task_id": "t", "n": 1.0}
            ),
        ]

    with pytest.raises(JournalIntegrityError, match="equivocated at sequence 1"):
        await follower.poll("hub-a", float_conflict)


async def test_unseen_historical_and_non_monotonic_sequences_fail_closed() -> None:
    anchor = HubEvent("hub-b", 1, 20.0, EventKind.LEDGER_TASK, {"task_id": "t", "status": "done"})
    follower = JournalReplayFollower(cursors={"hub-b": 2}, anchors=(anchor,))

    async def unseen_history(_after_seq: int) -> list[StoredEvent]:
        return [
            StoredEvent(
                seq=2,
                ts=25.0,
                kind=EventKind.LEDGER_TASK,
                payload={"task_id": "ghost", "status": "injected"},
            )
        ]

    with pytest.raises(JournalIntegrityError, match="unseen historical sequence 2"):
        await follower.poll("hub-b", unseen_history)
    assert "ghost" not in follower.observed().board

    async def rollback_batch(_after_seq: int) -> list[StoredEvent]:
        return [
            StoredEvent(seq=5, ts=50.0, kind=EventKind.LEDGER_TASK, payload={"task_id": "ok"}),
            StoredEvent(seq=4, ts=40.0, kind=EventKind.LEDGER_TASK, payload={"task_id": "back"}),
        ]

    with pytest.raises(JournalIntegrityError, match="unseen historical sequence 4"):
        await follower.poll("hub-b", rollback_batch)
    assert follower.cursor("hub-b") == 2
    assert "ok" not in follower.observed().board

    with pytest.raises(JournalIntegrityError, match="peer id"):
        await follower.poll("", rollback_batch)


def test_event_fingerprint_matches_core_and_rejects_malformed_shapes() -> None:
    sample = HubEvent(
        "hub-a",
        7,
        123.5,
        EventKind.LEDGER_TASK,
        {
            "task_id": "t",
            "none": None,
            "t": True,
            "f": False,
            "i": 42,
            "fl": 3.5,
            "s": "ok",
            "arr": [1, {"b": 2, "a": 1}],
        },
    )
    assert event_fingerprint(sample) == core_event_fingerprint(sample)

    cyclic_list: list[Any] = []
    cyclic_list.append(cyclic_list)
    cyclic_dict: dict[str, Any] = {}
    cyclic_dict["self"] = cyclic_dict
    deep: dict[str, Any] = {}
    cursor = deep
    for _ in range(70):
        nxt: dict[str, Any] = {}
        cursor["nested"] = nxt
        cursor = nxt

    bad_events = [
        HubEvent("", 1, 1.0, EventKind.CLAIM, {}),
        HubEvent("hub-a", 0, 1.0, EventKind.CLAIM, {}),
        HubEvent("hub-a", True, 1.0, EventKind.CLAIM, {}),
        HubEvent("hub-a", 1, cast("float", True), EventKind.CLAIM, {}),
        HubEvent("hub-a", 1, float("nan"), EventKind.CLAIM, {}),
        HubEvent("hub-a", 1, 10**400, EventKind.CLAIM, {}),
        HubEvent("hub-a", 1, 1.0, "", {}),
        HubEvent("hub-a", 1, 1.0, EventKind.CLAIM, cast("dict[str, Any]", "not-a-dict")),
        HubEvent("\ud800", 1, 1.0, EventKind.CLAIM, {}),
        HubEvent("hub-a", 1, 1.0, EventKind.CLAIM, {"f": float("inf")}),
        HubEvent("hub-a", 1, 1.0, EventKind.CLAIM, {"s": "\ud800"}),
        HubEvent("hub-a", 1, 1.0, EventKind.CLAIM, cast("dict[str, Any]", {1: "bad-key"})),
        HubEvent("hub-a", 1, 1.0, EventKind.CLAIM, {"\ud800": "bad-utf8-key"}),
        HubEvent("hub-a", 1, 1.0, EventKind.CLAIM, {"loop": cyclic_list}),
        HubEvent("hub-a", 1, 1.0, EventKind.CLAIM, {"loop": cyclic_dict}),
        HubEvent("hub-a", 1, 1.0, EventKind.CLAIM, deep),
        HubEvent("hub-a", 1, 1.0, EventKind.CLAIM, {"bad": object()}),
    ]
    for bad in bad_events:
        with pytest.raises(JournalIntegrityError):
            event_fingerprint(bad)


@pytest.mark.parametrize(
    "cursors",
    [
        {"": 0},
        {"hub-a": True},
        {"hub-a": -1},
        {"hub-a": 1.5},
    ],
)
def test_replay_rejects_invalid_seed_cursors(cursors: dict[str, Any]) -> None:
    untyped = any(
        not isinstance(peer, str) or not isinstance(cursor, int) for peer, cursor in cursors.items()
    )
    with raises_for_invalid_argument(JournalIntegrityError, match="cursors", untyped=untyped):
        JournalReplayFollower(cursors)


def test_replay_rejects_reordered_duplicate_and_excessive_anchors() -> None:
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
