# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — causal-bridge and cycle-witness checkpoint tests
"""Verify exact Core board-fold parity and anchor idempotence across pruning."""

from __future__ import annotations

import random
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_equivocation import event_fingerprint
from synapse_channel.core.multihub_fold import fold_observed_state
from synapse_channel.core.multihub_merge import HubEvent, merge_event_logs
from synapse_channel.core.persistence import StoredEvent
from synapse_channel.core.task_causality import TASK_CAUSAL_PARENT_FIELD

from synapse_fleet.journal_checkpoint import (
    CheckpointPeer,
    JournalCheckpoint,
    checkpoint_anchors,
    decode_checkpoint,
)
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_replay import JournalReplayFollower
from synapse_fleet.journal_retention import prune_before_checkpoint
from synapse_fleet.peer_journal import PeerJournal


def _parent_ref(event: HubEvent, *, fingerprint: str | None = None) -> dict[str, object]:
    return {
        "hub_id": event.hub_id,
        "seq": event.seq,
        "event_fingerprint": fingerprint or event_fingerprint(event),
    }


def _task_event(
    hub_id: str,
    seq: int,
    ts: float,
    task_id: str,
    status: str,
    *,
    parent: object = None,
) -> HubEvent:
    payload: dict[str, Any] = {"task_id": task_id, "status": status}
    if parent is not None:
        payload[TASK_CAUSAL_PARENT_FIELD] = parent
    return HubEvent(hub_id=hub_id, seq=seq, ts=ts, kind=EventKind.LEDGER_TASK, payload=payload)


def _peers_for(events: list[HubEvent]) -> dict[str, CheckpointPeer]:
    cursors: dict[str, int] = {}
    for event in events:
        cursors[event.hub_id] = max(cursors.get(event.hub_id, 0), event.seq)
    return {
        hub_id: CheckpointPeer(
            cursor=cursor,
            base_last_seq=0,
            base_chain_sha256=None,
            sealed_last_seq=0,
            sealed_chain_sha256=None,
        )
        for hub_id, cursor in cursors.items()
    }


def _as_dict(state: Mapping[str, object]) -> dict[str, Any]:
    return cast(dict[str, Any], state)


def test_intermediate_same_hub_bridge_preserves_winner_provenance_and_no_conflict() -> None:
    """Retaining the intermediate bridge prevents status reversion and fake conflicts."""
    b1 = _task_event("hub-b", 1, 500.0, "t1", "stale-high-clock")
    a1 = _task_event("hub-a", 1, 100.0, "t1", "initial")
    a2 = _task_event("hub-a", 2, 101.0, "t1", "merged", parent=_parent_ref(b1))
    a3 = _task_event("hub-a", 3, 102.0, "t1", "final-winner")
    events = [a1, a2, a3, b1]

    expected = fold_observed_state(merge_event_logs(events)).to_dict()
    checkpoint = JournalCheckpoint.create(
        created_at=600.0,
        peers=_peers_for(events),
        events=events,
    )

    state = _as_dict(checkpoint.observed_state)
    assert state == expected
    assert state["board"]["t1"]["status"] == "final-winner"
    assert state["board_provenance"]["t1"]["selection"] == "causal-head"
    assert state["board_provenance"]["t1"]["causal"] is True
    assert state["board_conflicts"] == {}
    assert a2 in checkpoint.anchors
    assert a1 not in checkpoint.anchors
    assert checkpoint_anchors(checkpoint.anchors) == checkpoint.anchors
    assert decode_checkpoint(checkpoint.to_bytes()) == checkpoint


def test_multiple_bridges_keep_single_canonical_bridge_and_skip_when_closure_covers() -> None:
    """Only one canonical bridge is kept per suppressed head, or none if closure already covers."""
    b1 = _task_event("hub-b", 1, 500.0, "t1", "stale")
    a1 = _task_event("hub-a", 1, 100.0, "t1", "bridge-1", parent=_parent_ref(b1))
    a2 = _task_event("hub-a", 2, 101.0, "t1", "bridge-2", parent=_parent_ref(b1))
    a3 = _task_event("hub-a", 3, 102.0, "t1", "latest")
    events = [a1, a2, a3, b1]

    anchors = checkpoint_anchors(events)
    assert anchors == checkpoint_anchors(anchors)
    assert a2 in anchors
    assert a1 not in anchors
    assert (
        fold_observed_state(anchors).to_dict()
        == fold_observed_state(merge_event_logs(events)).to_dict()
    )

    # If another head's explicit-parent closure already retains a1, a2 is no longer needed.
    c1 = _task_event("hub-c", 1, 103.0, "t1", "from-a1", parent=_parent_ref(a1))
    with_c = [a1, a2, a3, b1, c1]
    anchors_with_c = checkpoint_anchors(with_c)
    assert anchors_with_c == checkpoint_anchors(anchors_with_c)
    assert a1 in anchors_with_c
    assert a2 not in anchors_with_c
    assert (
        fold_observed_state(anchors_with_c).to_dict()
        == fold_observed_state(merge_event_logs(with_c)).to_dict()
    )


def test_cross_hub_and_same_hub_cycle_witnesses_preserve_cycle_rejected_status() -> None:
    """Cycles via intermediate bridges or same-hub forward pointers stay cycle-rejected."""
    # Case 1: Cross-hub cycle B1 -> A2 -> (same-hub) A1 -> B1
    a2_first = _task_event("hub-a", 2, 30.0, "t1", "a2")
    b1 = _task_event("hub-b", 1, 20.0, "t1", "b1", parent=_parent_ref(a2_first))
    a1_bridge = _task_event("hub-a", 1, 10.0, "t1", "a1", parent=_parent_ref(b1))
    cross_cycle = [a1_bridge, a2_first, b1]

    expected_cross = fold_observed_state(merge_event_logs(cross_cycle)).to_dict()
    ckpt_cross = JournalCheckpoint.create(
        created_at=100.0,
        peers=_peers_for(cross_cycle),
        events=cross_cycle,
    )
    cross_state = _as_dict(ckpt_cross.observed_state)
    assert cross_state == expected_cross
    contenders = cross_state["board_conflicts"]["t1"]["contenders"]
    assert contenders[-1]["causal_parent_status"] == "cycle-rejected"
    assert a1_bridge in ckpt_cross.anchors
    assert checkpoint_anchors(ckpt_cross.anchors) == ckpt_cross.anchors

    # Case 2: Same-hub forward-pointer cycle A2 -> (same-hub) A1 -> A2 below A3 and C1 -> A3
    a2_same = _task_event("hub-a", 2, 20.0, "t2", "a2")
    a1_same = _task_event("hub-a", 1, 10.0, "t2", "a1", parent=_parent_ref(a2_same))
    a3_same = _task_event("hub-a", 3, 30.0, "t2", "a3")
    c1 = _task_event("hub-c", 1, 40.0, "t2", "c1", parent=_parent_ref(a3_same))
    same_cycle = [a1_same, a2_same, a3_same, c1]

    expected_same = fold_observed_state(merge_event_logs(same_cycle)).to_dict()
    ckpt_same = JournalCheckpoint.create(
        created_at=100.0,
        peers=_peers_for(same_cycle),
        events=same_cycle,
    )
    same_state = _as_dict(ckpt_same.observed_state)
    assert same_state == expected_same
    assert same_state["board_provenance"]["t2"]["causal_parent_status"] == "cycle-rejected"
    assert a1_same in ckpt_same.anchors
    assert a2_same in ckpt_same.anchors
    assert checkpoint_anchors(ckpt_same.anchors) == ckpt_same.anchors


def test_cycle_witness_handles_already_cyclic_heads_and_shorter_later_cycles() -> None:
    """Already-cyclic heads add no extras; shorter cycles beat longer earlier cycles."""
    # A 4-hub cycle starting at hub-a alongside a 2-hub cycle on hub-c/hub-d plus a second
    # 2-hub cycle on hub-e/hub-f and an extra node pointing back to hub-a.
    c_two = _task_event("hub-c", 3, 30.0, "t1", "c3")
    d_two = _task_event("hub-d", 3, 40.0, "t1", "d3")
    a_two = _task_event("hub-a", 2, 10.0, "t1", "a2")
    b_two = _task_event("hub-b", 2, 20.0, "t1", "b2")
    a_one = _task_event("hub-a", 1, 11.0, "t1", "a1", parent=_parent_ref(b_two))
    b_one = _task_event("hub-b", 1, 21.0, "t1", "b1", parent=_parent_ref(c_two))
    c_one = _task_event("hub-c", 1, 31.0, "t1", "c1", parent=_parent_ref(d_two))
    c_two_bridge = _task_event("hub-c", 2, 31.5, "t1", "c2", parent=_parent_ref(d_two))
    d_one = _task_event("hub-d", 1, 41.0, "t1", "d1", parent=_parent_ref(a_two))
    d_two_bridge = _task_event("hub-d", 2, 41.5, "t1", "d2", parent=_parent_ref(c_two))
    c_head = _task_event("hub-c", 4, 32.0, "t1", "c4")
    d_head = _task_event("hub-d", 4, 42.0, "t1", "d4")
    e2 = _task_event("hub-e", 2, 50.0, "t1", "e2")
    f2 = _task_event("hub-f", 2, 60.0, "t1", "f2")
    e1 = _task_event("hub-e", 1, 51.0, "t1", "e1", parent=_parent_ref(f2))
    f1 = _task_event("hub-f", 1, 61.0, "t1", "f1", parent=_parent_ref(e2))
    g_head = _task_event("hub-g", 2, 70.0, "t1", "g2")
    g_one = _task_event("hub-g", 1, 71.0, "t1", "g1", parent=_parent_ref(a_two))
    events = [
        a_one,
        a_two,
        b_one,
        b_two,
        c_one,
        c_two_bridge,
        c_two,
        c_head,
        d_one,
        d_two_bridge,
        d_two,
        d_head,
        e1,
        e2,
        f1,
        f2,
        g_one,
        g_head,
    ]
    anchors = checkpoint_anchors(events)
    assert anchors == checkpoint_anchors(anchors)
    assert (
        fold_observed_state(anchors).to_dict()
        == fold_observed_state(merge_event_logs(events)).to_dict()
    )
    # Shortest 2-cycle (c1, d2_bridge) was selected over the 4-cycle (a1, b1, c1, d1).
    assert a_one not in anchors
    assert c_one in anchors
    assert d_two_bridge in anchors

    # Already-cyclic heads case: heads themselves form a cycle (e.g. a1 -> b1 via same-hub a2 -> a1,
    # where b1 -> a1 is a head whose parent closure already retains a1 -> cycle already present!).
    a2_h = _task_event("hub-a", 2, 20.0, "t3", "a2")
    b1_h = _task_event("hub-b", 1, 15.0, "t3", "b1", parent=_parent_ref(a2_h))
    a1_h = _task_event("hub-a", 1, 10.0, "t3", "a1", parent=_parent_ref(b1_h))
    b2_h = _task_event("hub-b", 2, 25.0, "t3", "b2", parent=_parent_ref(a1_h))
    already_cyclic = [a1_h, a2_h, b1_h, b2_h]
    # Closure of head b2_h pulls a1_h -> b1_h -> a2_h, which is ALREADY cyclic!
    anchors_h = checkpoint_anchors(already_cyclic)
    assert anchors_h == checkpoint_anchors(anchors_h)
    assert (
        fold_observed_state(anchors_h).to_dict()
        == fold_observed_state(merge_event_logs(already_cyclic)).to_dict()
    )

    # A 3-cycle on hub-a/hub-b/hub-c sets limit=3, so BFS on a later 4-cycle on hub-d..hub-g
    # prunes at depth == limit and still selects the deterministic shorter 3-cycle.
    p_a2 = _task_event("hub-a", 2, 10.0, "t4", "a2")
    p_b2 = _task_event("hub-b", 2, 20.0, "t4", "b2")
    p_c2 = _task_event("hub-c", 2, 30.0, "t4", "c2")
    p_a1 = _task_event("hub-a", 1, 11.0, "t4", "a1", parent=_parent_ref(p_b2))
    p_b1 = _task_event("hub-b", 1, 21.0, "t4", "b1", parent=_parent_ref(p_c2))
    p_c1 = _task_event("hub-c", 1, 31.0, "t4", "c1", parent=_parent_ref(p_a2))
    p_d2 = _task_event("hub-d", 2, 40.0, "t4", "d2")
    p_e2 = _task_event("hub-e", 2, 50.0, "t4", "e2")
    p_f2 = _task_event("hub-f", 2, 60.0, "t4", "f2")
    p_g2 = _task_event("hub-g", 2, 70.0, "t4", "g2")
    p_d1 = _task_event("hub-d", 1, 41.0, "t4", "d1", parent=_parent_ref(p_e2))
    p_e1 = _task_event("hub-e", 1, 51.0, "t4", "e1", parent=_parent_ref(p_f2))
    p_f1 = _task_event("hub-f", 1, 61.0, "t4", "f1", parent=_parent_ref(p_g2))
    p_g1 = _task_event("hub-g", 1, 71.0, "t4", "g1", parent=_parent_ref(p_d2))
    cutoff_events = [
        p_a1,
        p_a2,
        p_b1,
        p_b2,
        p_c1,
        p_c2,
        p_d1,
        p_d2,
        p_e1,
        p_e2,
        p_f1,
        p_f2,
        p_g1,
        p_g2,
    ]
    cutoff_anchors = checkpoint_anchors(cutoff_events)
    assert cutoff_anchors == checkpoint_anchors(cutoff_anchors)
    assert (
        fold_observed_state(cutoff_anchors).to_dict()
        == fold_observed_state(merge_event_logs(cutoff_events)).to_dict()
    )
    assert p_a1 in cutoff_anchors
    assert p_d1 not in cutoff_anchors

    # A later length-1 same-hub cycle beats an earlier length-2 cycle and terminates early.
    q_a2 = _task_event("hub-a", 2, 10.0, "t5", "a2")
    q_b2 = _task_event("hub-b", 2, 20.0, "t5", "b2")
    q_a1 = _task_event("hub-a", 1, 11.0, "t5", "a1", parent=_parent_ref(q_b2))
    q_b1 = _task_event("hub-b", 1, 21.0, "t5", "b1", parent=_parent_ref(q_a2))
    q_c2 = _task_event("hub-c", 2, 30.0, "t5", "c2")
    q_c1 = _task_event("hub-c", 1, 31.0, "t5", "c1", parent=_parent_ref(q_c2))
    q_c3 = _task_event("hub-c", 3, 32.0, "t5", "c3")
    q_d2 = _task_event("hub-d", 2, 40.0, "t5", "d2")
    q_d1 = _task_event("hub-d", 1, 41.0, "t5", "d1", parent=_parent_ref(q_d2))
    q_d3 = _task_event("hub-d", 3, 42.0, "t5", "d3")
    short_events = [q_a1, q_a2, q_b1, q_b2, q_c1, q_c2, q_c3, q_d1, q_d2, q_d3]
    short_anchors = checkpoint_anchors(short_events)
    assert short_anchors == checkpoint_anchors(short_anchors)
    assert (
        fold_observed_state(short_anchors).to_dict()
        == fold_observed_state(merge_event_logs(short_events)).to_dict()
    )
    assert q_c1 in short_anchors
    assert q_c2 in short_anchors
    assert q_a1 not in short_anchors
    assert q_d1 not in short_anchors


def test_non_verified_parent_kinds_do_not_form_false_bridges_or_cycles() -> None:
    """Invalid, wrong-task, self-parent, and mismatched-fingerprint refs are ignored as bridges."""
    other_task = _task_event("hub-b", 1, 50.0, "other-task", "open")
    b1 = _task_event("hub-b", 2, 500.0, "t1", "stale")
    a1_invalid = _task_event("hub-a", 1, 10.0, "t1", "bad-parent", parent={"bad": True})
    a2_wrong_task = _task_event(
        "hub-a", 2, 20.0, "t1", "wrong-task", parent=_parent_ref(other_task)
    )
    a3_mismatch = _task_event(
        "hub-a",
        3,
        30.0,
        "t1",
        "bad-fp",
        parent=_parent_ref(b1, fingerprint="0" * 64),
    )
    a4_missing = _task_event(
        "hub-a",
        4,
        40.0,
        "t1",
        "missing-ref",
        parent={"hub_id": "hub-z", "seq": 99, "event_fingerprint": "1" * 64},
    )
    a5_self = _task_event(
        "hub-a",
        5,
        50.0,
        "t1",
        "self-ref",
        parent={"hub_id": "hub-a", "seq": 5, "event_fingerprint": "2" * 64},
    )
    a6_head = _task_event("hub-a", 6, 60.0, "t1", "latest")
    events = [other_task, b1, a1_invalid, a2_wrong_task, a3_mismatch, a4_missing, a5_self, a6_head]

    anchors = checkpoint_anchors(events)
    assert anchors == checkpoint_anchors(anchors)
    assert {e.identity for e in anchors} == {other_task.identity, b1.identity, a6_head.identity}
    assert (
        fold_observed_state(anchors).to_dict()
        == fold_observed_state(merge_event_logs(events)).to_dict()
    )


@pytest.mark.asyncio
async def test_journal_checkpoint_prune_and_replay_preserve_bridge_and_recompact(
    tmp_path: Path,
) -> None:
    """End-to-end PeerJournal checkpoint -> prune -> suffix append -> re-checkpoint matches Core."""
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1_000_000, segment_max_events=1),
    )
    b1_hub = _task_event("hub-b", 1, 500.0, "t1", "stale-high-clock")
    a1_hub = _task_event("hub-a", 1, 100.0, "t1", "initial")
    a2_hub = _task_event("hub-a", 2, 101.0, "t1", "merged", parent=_parent_ref(b1_hub))
    a3_hub = _task_event("hub-a", 3, 102.0, "t1", "v3")
    a4_hub = _task_event("hub-a", 4, 103.0, "t1", "v4-after-prune")

    journal.append_events(
        "hub-b",
        [StoredEvent(b1_hub.seq, b1_hub.ts, b1_hub.kind, dict(b1_hub.payload))],
    )
    for ev in (a1_hub, a2_hub, a3_hub):
        journal.append_events(
            "hub-a",
            [StoredEvent(ev.seq, ev.ts, ev.kind, dict(ev.payload))],
        )

    first = journal.create_checkpoint(clock=lambda: 600.0)
    prune_before_checkpoint(journal)

    # Append post-prune update a4 and replay from the pruned journal
    journal.append_events(
        "hub-a",
        [StoredEvent(a4_hub.seq, a4_hub.ts, a4_hub.kind, dict(a4_hub.payload))],
    )
    plan = PeerJournal(state).replay_plan()
    follower = JournalReplayFollower.from_checkpoint(plan.checkpoint)
    for peer_id, suffix in plan.suffixes.items():

        async def fetch(
            after_seq: int,
            rows: tuple[StoredEvent, ...] = suffix,
        ) -> tuple[StoredEvent, ...]:
            return tuple(row for row in rows if row.seq > after_seq)

        await follower.poll(peer_id, fetch)

    full_events = [a1_hub, a2_hub, a3_hub, a4_hub, b1_hub]
    expected_full = fold_observed_state(merge_event_logs(full_events)).to_dict()
    assert follower.observed().to_dict() == expected_full
    assert follower.observed().to_dict()["board"]["t1"]["status"] == "v4-after-prune"
    assert follower.observed().to_dict()["board_provenance"]["t1"]["selection"] == "causal-head"
    assert follower.observed().to_dict()["board_conflicts"] == {}

    # A second checkpoint drops the superseded a3 while keeping bridge a2 and new head a4.
    second = journal.create_checkpoint(clock=lambda: 700.0)
    assert second.observed_state == expected_full
    assert a2_hub in second.anchors
    assert a4_hub in second.anchors
    assert a3_hub not in second.anchors
    assert _as_dict(first.observed_state)["board"]["t1"]["status"] == "v3"


def test_randomized_multihub_dags_and_cycles_match_core_fold_and_are_idempotent() -> None:
    """Oracle test across 200 seeded graphs covering bridges, cycles, and bad parent refs."""
    rng = random.Random(20261127)
    hubs = ("hub-a", "hub-b", "hub-c", "hub-d")
    tasks = ("t1", "t2")

    for trial in range(200):
        # Generate raw events in random creation order so realistic cycles via same-hub edges
        # (creating seq=2 before seq=1 references it, or cross-hub cycles) occur frequently.
        per_hub_seqs: dict[str, list[int]] = {
            hub: list(range(1, rng.randint(1, 5))) for hub in hubs[: rng.randint(2, 4)]
        }
        slots = [(hub, seq) for hub, seqs in per_hub_seqs.items() for seq in seqs]
        rng.shuffle(slots)

        created: list[HubEvent] = []
        for idx, (hub, seq) in enumerate(slots):
            task_id = rng.choice(tasks)
            ts = float(rng.randint(1, 1000))
            parent: object = None
            roll = rng.random()
            if created and roll < 0.45:
                target = rng.choice(created)
                parent = _parent_ref(target)
            elif created and roll < 0.52:
                target = rng.choice(created)
                parent = _parent_ref(target, fingerprint="f" * 64)
            elif roll < 0.56:
                parent = {"invalid": True}
            elif roll < 0.60:
                parent = {"hub_id": "hub-missing", "seq": 999, "event_fingerprint": "a" * 64}
            created.append(_task_event(hub, seq, ts, task_id, f"s-{trial}-{idx}", parent=parent))

        merged = merge_event_logs(created)
        expected = fold_observed_state(merged).to_dict()
        anchors = checkpoint_anchors(merged)
        assert fold_observed_state(anchors).to_dict() == expected, f"fold mismatch on trial {trial}"
        assert checkpoint_anchors(anchors) == anchors, f"non-idempotent on trial {trial}"
        ckpt = JournalCheckpoint.create(
            created_at=2000.0,
            peers=_peers_for(list(merged)),
            events=merged,
        )
        assert ckpt.observed_state == expected
        assert decode_checkpoint(ckpt.to_bytes()) == ckpt
