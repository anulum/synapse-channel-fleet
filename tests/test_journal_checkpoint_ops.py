# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — checkpoint operations against the real journal store
"""Seal, verify, replay, advance, and reject missing checkpointed peers."""

from dataclasses import replace

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_fold import fold_observed_state
from synapse_channel.core.multihub_merge import HubEvent, merge_event_logs
from synapse_channel.core.persistence import StoredEvent

from journal_test_support import cursor_path, journal_path, segment_dir, segment_paths
from synapse_fleet import journal_checkpoint_ops
from synapse_fleet.journal_checkpoint import checkpoint_path
from synapse_fleet.journal_checkpoint_ops import (
    make_replay_plan,
    persist_checkpoint,
    verify_checkpoint,
    verify_checkpoint_proof,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_manifest import SegmentManifest
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_replay import JournalReplayFollower
from synapse_fleet.peer_journal import PeerJournal


async def test_checkpoint_operations_replay_only_suffix_with_exact_core_fold(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1_000_000, segment_max_events=10_000),
    )
    prefix_a = [
        StoredEvent(1, 10.0, EventKind.LEDGER_TASK, {"task_id": "t", "status": "open"}),
        StoredEvent(2, 30.0, EventKind.CLAIM, {"task_id": "t", "owner": "alice"}),
    ]
    prefix_b = [
        StoredEvent(1, 20.0, EventKind.LEDGER_TASK, {"task_id": "t", "status": "done"}),
        StoredEvent(2, 40.0, EventKind.RELEASE, {"task_id": "t"}),
    ]
    journal.append_events("hub-a", prefix_a)
    journal.append_events("hub-b", prefix_b)

    first = persist_checkpoint(journal, clock=lambda: 50.0)

    assert len(segment_paths(state, "hub-a")) == 1
    assert len(segment_paths(state, "hub-b")) == 1
    assert first.peers["hub-a"].cursor == 2
    assert first.peers["hub-a"].event_count == 2
    assert "t" in first.observed_state["board_conflicts"]
    assert make_replay_plan(journal).suffixes == {"hub-a": (), "hub-b": ()}

    suffix = [
        StoredEvent(3, 15.0, EventKind.LEDGER_TASK, {"task_id": "t", "status": "middle"}),
        StoredEvent(4, 35.0, EventKind.CLAIM, {"task_id": "t", "owner": "late"}),
    ]
    journal.append_events("hub-a", suffix)
    plan = journal.replay_plan()
    assert plan.checkpoint == first
    assert [event.seq for event in plan.suffixes["hub-a"]] == [3, 4]
    assert plan.suffixes["hub-b"] == ()

    follower = JournalReplayFollower.from_checkpoint(plan.checkpoint)
    for peer_id, events in plan.suffixes.items():

        async def fetch(after_seq, retained=events):
            return tuple(event for event in retained if event.seq > after_seq)

        await follower.poll(peer_id, fetch)

    full = fold_observed_state(
        merge_event_logs(
            [HubEvent.from_stored("hub-a", event) for event in (*prefix_a, *suffix)],
            [HubEvent.from_stored("hub-b", event) for event in prefix_b],
        )
    )
    assert follower.observed().to_dict() == full.to_dict()

    second = journal.create_checkpoint(clock=lambda: 60.0)
    assert second.peers["hub-a"].event_count == 4
    assert second.observed_state == full.to_dict()
    assert "t" in second.observed_state["board_conflicts"]
    assert verify_checkpoint(journal) == second
    assert journal.replay_plan().suffixes == {"hub-a": (), "hub-b": ()}


def test_verification_rejects_complete_loss_of_a_checkpointed_peer(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events(
        "hub-a",
        [StoredEvent(1, 10.0, EventKind.LEDGER_TASK, {"task_id": "t"})],
    )
    persist_checkpoint(journal, clock=lambda: 20.0)

    for path in segment_dir(state, "hub-a").iterdir():
        path.unlink()
    segment_dir(state, "hub-a").rmdir()
    cursor_path(state, "hub-a").unlink()

    assert journal.peers() == []
    with pytest.raises(JournalIntegrityError, match="missing durable state: hub-a"):
        verify_checkpoint(journal)


def test_checkpoint_proof_rejects_every_invalid_ancestry_relation(tmp_path):
    journal = PeerJournal(
        tmp_path / "state",
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=1),
    )
    journal.append_events(
        "hub-a",
        [StoredEvent(1, 10.0, EventKind.LEDGER_TASK, {"task_id": "t"})],
    )
    checkpoint = persist_checkpoint(journal, clock=lambda: 20.0)
    state = journal.segment_state("hub-a")
    proof = checkpoint.peers["hub-a"]

    with pytest.raises(JournalIntegrityError, match="exceeds durable cursor"):
        verify_checkpoint_proof("hub-a", state, 1, replace(proof, cursor=2))

    compact = replace(
        state,
        manifest=SegmentManifest(
            peer_id="hub-a",
            base_last_seq=1,
            base_chain_sha256="f" * 64,
            next_ordinal=2,
        ),
    )
    with pytest.raises(JournalIntegrityError, match="has no checkpoint proof"):
        verify_checkpoint_proof("hub-a", compact, 1, None)
    with pytest.raises(JournalIntegrityError, match="not proven"):
        verify_checkpoint_proof("hub-a", compact, 1, proof)

    absent_head = replace(proof, sealed_chain_sha256="f" * 64)
    with pytest.raises(JournalIntegrityError, match="absent from the manifest"):
        verify_checkpoint_proof("hub-a", state, 1, absent_head)


def test_verification_rejects_cursor_mismatch(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events(
        "hub-a",
        [StoredEvent(1, 10.0, EventKind.LEDGER_TASK, {"task_id": "t"})],
    )
    cursor_path(state, "hub-a").write_text("0")

    with pytest.raises(JournalIntegrityError, match="behind segmented journal tail"):
        verify_checkpoint(journal)


def test_checkpoint_refuses_concurrent_cursor_change_and_missing_write_postcondition(
    tmp_path, monkeypatch
):
    changing = PeerJournal(tmp_path / "changing")
    changing.append_events(
        "hub-a",
        [StoredEvent(1, 10.0, EventKind.LEDGER_TASK, {"task_id": "t"})],
    )
    original_cursor = changing.cursor_at
    calls = 0

    def changed_cursor(state_descriptor, peer_id):
        nonlocal calls
        calls += 1
        return original_cursor(state_descriptor, peer_id) if calls == 1 else 0

    monkeypatch.setattr(changing, "cursor_at", changed_cursor)
    with pytest.raises(JournalIntegrityError, match="checkpoint refused"):
        persist_checkpoint(changing, clock=lambda: 20.0)

    unwritten = PeerJournal(tmp_path / "unwritten")
    unwritten.append_events(
        "hub-a",
        [StoredEvent(1, 10.0, EventKind.LEDGER_TASK, {"task_id": "t"})],
    )
    monkeypatch.setattr(journal_checkpoint_ops, "write_checkpoint_at", lambda *_args: None)
    with pytest.raises(JournalIntegrityError, match="postcondition"):
        persist_checkpoint(unwritten, clock=lambda: 20.0)


@pytest.mark.parametrize("aba_restore", [False, True])
def test_checkpoint_creation_stays_on_one_state_root_generation(
    tmp_path,
    monkeypatch,
    aba_restore,
):
    state = tmp_path / "state"
    replacement = tmp_path / "replacement"
    original_tree = tmp_path / "validated-original-tree"
    displaced_replacement = tmp_path / "displaced-replacement"
    original = PeerJournal(state)
    other = PeerJournal(replacement)
    original.append_events(
        "hub-a",
        [StoredEvent(1, 1.0, EventKind.LEDGER_TASK, {"task_id": "t", "source": "original"})],
    )
    other.append_events(
        "hub-a",
        [
            StoredEvent(
                1,
                1.0,
                EventKind.LEDGER_TASK,
                {"task_id": "t", "source": "replacement"},
            )
        ],
    )
    real_peers_at = original.peers_at
    calls = 0

    def peers_then_swap(state_descriptor):
        nonlocal calls
        result = real_peers_at(state_descriptor)
        calls += 1
        if calls == 2:
            state.rename(original_tree)
            replacement.rename(state)
        elif calls == 3 and aba_restore:
            state.rename(displaced_replacement)
            original_tree.rename(state)
        return result

    monkeypatch.setattr(original, "peers_at", peers_then_swap)

    checkpoint = persist_checkpoint(original, clock=lambda: 2.0)

    original_root = state if aba_restore else original_tree
    replacement_root = displaced_replacement if aba_restore else state
    assert checkpoint.observed_state["board"]["t"]["source"] == "original"
    assert checkpoint_path(original_root).exists()
    assert not checkpoint_path(replacement_root).exists()
    assert len(segment_paths(original_root, "hub-a")) == 1
    assert segment_paths(replacement_root, "hub-a") == []
    assert not journal_path(original_root, "hub-a").exists()
    assert journal_path(replacement_root, "hub-a").exists()


@pytest.mark.parametrize("aba_restore", [False, True])
def test_checkpoint_verification_stays_on_one_state_root_generation(
    tmp_path,
    monkeypatch,
    aba_restore,
):
    state = tmp_path / "state"
    replacement = tmp_path / "replacement"
    original_tree = tmp_path / "validated-original-tree"
    displaced_replacement = tmp_path / "displaced-replacement"
    original = PeerJournal(state)
    other = PeerJournal(replacement)
    original.append_events(
        "hub-a",
        [StoredEvent(1, 1.0, EventKind.LEDGER_TASK, {"task_id": "t", "source": "original"})],
    )
    other.append_events(
        "hub-a",
        [
            StoredEvent(
                1,
                1.0,
                EventKind.LEDGER_TASK,
                {"task_id": "t", "source": "replacement"},
            )
        ],
    )
    expected = persist_checkpoint(original, clock=lambda: 2.0)
    persist_checkpoint(other, clock=lambda: 3.0)
    real_load = journal_checkpoint_ops.load_checkpoint_at
    real_peers_at = original.peers_at
    swapped = False

    def load_then_swap(state_descriptor):
        nonlocal swapped
        result = real_load(state_descriptor)
        state.rename(original_tree)
        replacement.rename(state)
        swapped = True
        return result

    def peers_then_restore(state_descriptor):
        result = real_peers_at(state_descriptor)
        if aba_restore and swapped:
            state.rename(displaced_replacement)
            original_tree.rename(state)
        return result

    monkeypatch.setattr(journal_checkpoint_ops, "load_checkpoint_at", load_then_swap)
    monkeypatch.setattr(original, "peers_at", peers_then_restore)

    assert verify_checkpoint(original) == expected
