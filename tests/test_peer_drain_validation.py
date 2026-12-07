# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict peer-drain validation and overlap tests
"""Prove drain_peer refuses unvalidated wire events at or below the durable cursor."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from pathlib import Path

import pytest
from synapse_channel.federation_api.models import (
    StoredEvent,
)
from synapse_channel.federation_api.peers import (
    EventFetcher,
    ObservedState,
)

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_replay import JournalReplayFollower
from synapse_fleet.journal_retention import prune_before_checkpoint
from synapse_fleet.peer_drain import DrainBudget, PeerDrainProtocolError, drain_peer
from synapse_fleet.peer_journal import PeerJournal


def _seed_gapped_journal(tmp_path: Path) -> tuple[PeerJournal, JournalReplayFollower]:
    """Create a checkpointed journal with a compacted/gapped sequence range."""
    journal = PeerJournal(tmp_path / "state")
    journal.append_events(
        "hub-b",
        [
            StoredEvent(1, 1.0, "task_update", {"task_id": "t1", "status": "open"}),
            StoredEvent(2, 2.0, "task_update", {"task_id": "t1", "status": "in_progress"}),
            StoredEvent(10, 10.0, "task_update", {"task_id": "t10", "status": "open"}),
        ],
    )
    checkpoint = journal.create_checkpoint()
    follower = JournalReplayFollower.from_checkpoint(checkpoint)
    return journal, follower


async def test_gap_injection_below_durable_cursor_is_refused(tmp_path: Path) -> None:
    """A peer returning a forged event inside a historical gap fails closed."""
    journal, follower = _seed_gapped_journal(tmp_path)
    forged = StoredEvent(5, 5.0, "claim", {"task_id": "forged-gap", "owner": "attacker"})

    async def fetcher(_after_seq: int) -> Sequence[StoredEvent]:
        return [forged]

    with pytest.raises(PeerDrainProtocolError, match="at or below requested cursor 10"):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=10,
            follower=follower,
            journal=journal,
            fetcher=fetcher,
            budget=DrainBudget(),
        )

    assert "forged-gap" not in repr(follower.observed())
    assert journal.cursor("hub-b") == 10
    assert [ev.seq for ev in journal.read_events("hub-b")] == [1, 2, 10]


async def test_superseded_non_anchor_sequence_injection_is_refused(tmp_path: Path) -> None:
    """A peer cannot inject a forged event at a non-anchor sequence after checkpoint."""
    journal, follower = _seed_gapped_journal(tmp_path)
    forged = StoredEvent(1, 1.0, "claim", {"task_id": "forged-non-anchor", "owner": "attacker"})

    async def fetcher(_after_seq: int) -> Sequence[StoredEvent]:
        return [forged]

    with pytest.raises(PeerDrainProtocolError, match="at or below requested cursor 10"):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=10,
            follower=follower,
            journal=journal,
            fetcher=fetcher,
            budget=DrainBudget(),
        )

    assert "forged-non-anchor" not in repr(follower.observed())
    assert journal.cursor("hub-b") == 10


async def test_mixed_regressive_and_fresh_page_is_refused_whole(tmp_path: Path) -> None:
    """A page mixing a regressive sequence with a valid new sequence writes nothing."""
    journal, follower = _seed_gapped_journal(tmp_path)
    forged = StoredEvent(5, 5.0, "claim", {"task_id": "forged-mixed", "owner": "attacker"})
    fresh = StoredEvent(11, 11.0, "claim", {"task_id": "t11", "owner": "legit"})

    async def fetcher(_after_seq: int) -> Sequence[StoredEvent]:
        return [forged, fresh]

    with pytest.raises(PeerDrainProtocolError, match="at or below requested cursor 10"):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=10,
            follower=follower,
            journal=journal,
            fetcher=fetcher,
            budget=DrainBudget(),
        )

    assert journal.cursor("hub-b") == 10
    assert follower.cursor("hub-b") == 10
    assert "forged-mixed" not in repr(follower.observed())
    assert "t11" not in repr(follower.observed())


async def test_non_monotonic_mixed_page_is_refused_before_journal_write(tmp_path: Path) -> None:
    """An out-of-order page ``[11, 3]`` is rejected whole before appending 11."""
    journal, follower = _seed_gapped_journal(tmp_path)
    fresh = StoredEvent(11, 11.0, "claim", {"task_id": "t11", "owner": "legit"})
    forged = StoredEvent(3, 3.0, "claim", {"task_id": "forged-oot", "owner": "attacker"})

    async def fetcher(_after_seq: int) -> Sequence[StoredEvent]:
        return [fresh, forged]

    with pytest.raises(JournalIntegrityError, match="non-monotonic"):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=10,
            follower=follower,
            journal=journal,
            fetcher=fetcher,
            budget=DrainBudget(),
        )

    assert journal.cursor("hub-b") == 10
    assert follower.cursor("hub-b") == 10
    assert "forged-oot" not in repr(follower.observed())


@pytest.mark.parametrize(
    "bad_event",
    [
        StoredEvent(0, 0.0, "claim", {"task_id": "zero", "owner": "attacker"}),
        StoredEvent(-1, 1.0, "claim", {"task_id": "neg", "owner": "attacker"}),
        StoredEvent(True, 1.0, "claim", {"task_id": "bool", "owner": "attacker"}),
        StoredEvent(5, float("nan"), "claim", {"task_id": "nan-ts", "owner": "attacker"}),
        StoredEvent(5, 5.0, "", {"task_id": "empty-kind"}),
    ],
)
async def test_malformed_wire_event_below_durable_cursor_never_poisons_follower(
    tmp_path: Path, bad_event: StoredEvent
) -> None:
    """Structurally invalid events with ``seq <= durable_before`` never reach the follower."""
    journal, follower = _seed_gapped_journal(tmp_path)

    async def fetcher(_after_seq: int) -> Sequence[StoredEvent]:
        return [bad_event]

    with pytest.raises(JournalIntegrityError):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=10,
            follower=follower,
            journal=journal,
            fetcher=fetcher,
            budget=DrainBudget(),
        )

    # Follower remains healthy and unpoisoned after the rejected poll.
    observed = follower.observed()
    assert observed is not None
    assert follower.cursor("hub-b") == 10
    assert journal.cursor("hub-b") == 10


async def test_follower_leading_durable_journal_fails_closed(tmp_path: Path) -> None:
    """A follower cursor ahead of the durable journal is refused before any write."""
    journal = PeerJournal(tmp_path / "state")
    journal.append_events("hub-b", [StoredEvent(1, 1.0, "task_update", {"task_id": "t1"})])
    leading_follower = JournalReplayFollower(cursors={"hub-b": 5}, anchors=())

    async def fetcher(_after_seq: int) -> Sequence[StoredEvent]:
        return []

    with pytest.raises(JournalIntegrityError, match="leads durable journal cursor"):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=10,
            follower=leading_follower,
            journal=journal,
            fetcher=fetcher,
            budget=DrainBudget(),
        )


async def test_lagging_follower_receives_verified_durable_overlap_and_fresh_events(
    tmp_path: Path,
) -> None:
    """A lagging follower advances using verified local durable overlap plus fresh events."""
    journal = PeerJournal(tmp_path / "state")
    ev1 = StoredEvent(1, 1.0, "task_update", {"task_id": "t1", "flag": True})
    ev2 = StoredEvent(2, 2.0, "task_update", {"task_id": "t2", "flag": True})
    ev3 = StoredEvent(3, 3.0, "task_update", {"task_id": "t3", "status": "open"})
    journal.append_events("hub-b", [ev1, ev2])
    lagging = JournalReplayFollower(cursors={"hub-b": 1}, anchors=())

    async def fetcher(after_seq: int) -> Sequence[StoredEvent]:
        assert after_seq == 1
        return [ev2, ev3]

    result = await drain_peer(
        peer_id="hub-b",
        batch_limit=10,
        follower=lagging,
        journal=journal,
        fetcher=fetcher,
        budget=DrainBudget(),
    )

    assert result.caught_up is True
    assert result.new_events == 1
    assert journal.cursor("hub-b") == 3
    assert lagging.cursor("hub-b") == 3
    assert "t2" in repr(lagging.observed())
    assert "t3" in repr(lagging.observed())


async def test_lagging_follower_without_wire_overlap_still_replays_durable_suffix(
    tmp_path: Path,
) -> None:
    """If the wire returns only post-durable events, a lagging follower still gets local overlap."""
    journal = PeerJournal(tmp_path / "state")
    ev1 = StoredEvent(1, 1.0, "task_update", {"task_id": "t1", "status": "open"})
    ev2 = StoredEvent(2, 2.0, "task_update", {"task_id": "t2", "status": "open"})
    ev3 = StoredEvent(3, 3.0, "task_update", {"task_id": "t3", "status": "open"})
    journal.append_events("hub-b", [ev1, ev2])
    lagging = JournalReplayFollower(cursors={"hub-b": 1}, anchors=())

    async def fetcher(_after_seq: int) -> Sequence[StoredEvent]:
        return [ev3]

    result = await drain_peer(
        peer_id="hub-b",
        batch_limit=10,
        follower=lagging,
        journal=journal,
        fetcher=fetcher,
        budget=DrainBudget(),
    )

    assert result.caught_up is True
    assert result.new_events == 1
    assert lagging.cursor("hub-b") == 3
    assert "t2" in repr(lagging.observed())
    assert "t3" in repr(lagging.observed())


@pytest.mark.parametrize(
    "tampered_overlap",
    [
        # Direct payload forgery on existing seq 2.
        StoredEvent(2, 2.0, "claim", {"task_id": "forged-overlap", "owner": "attacker"}),
        # Subtle Python bool/int equivocation in a served field: durable has
        # {"epoch": True}, wire sends {"epoch": 1}.
        StoredEvent(2, 2.0, "task_update", {"task_id": "t2", "epoch": 1}),
        # Forged event inside a gap within (after_seq=1, durable_before=10].
        StoredEvent(5, 5.0, "claim", {"task_id": "forged-gap-overlap", "owner": "attacker"}),
    ],
)
async def test_lagging_follower_rejects_disagreeing_wire_overlap_before_appending(
    tmp_path: Path, tampered_overlap: StoredEvent
) -> None:
    """Any wire overlap event disagreeing with canonical durable bytes fails closed whole."""
    journal = PeerJournal(tmp_path / "state")
    journal.append_events(
        "hub-b",
        [
            StoredEvent(1, 1.0, "task_update", {"task_id": "t1", "epoch": True}),
            StoredEvent(2, 2.0, "task_update", {"task_id": "t2", "epoch": True}),
            StoredEvent(10, 10.0, "task_update", {"task_id": "t10", "epoch": True}),
        ],
    )
    lagging = JournalReplayFollower(cursors={"hub-b": 1}, anchors=())
    fresh = StoredEvent(11, 11.0, "task_update", {"task_id": "t11", "status": "open"})

    async def fetcher(_after_seq: int) -> Sequence[StoredEvent]:
        return [tampered_overlap, fresh]

    with pytest.raises(JournalIntegrityError, match="disagreeing with durable journal"):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=10,
            follower=lagging,
            journal=journal,
            fetcher=fetcher,
            budget=DrainBudget(),
        )

    assert journal.cursor("hub-b") == 10
    assert lagging.cursor("hub-b") == 1
    assert "forged" not in repr(lagging.observed())
    assert "t11" not in repr(lagging.observed())


async def test_lagging_follower_below_pruned_base_fails_closed(tmp_path: Path) -> None:
    """A lagging follower behind a pruned segment base refuses unverified wire replay."""
    policy = JournalPolicy(segment_max_events=2, segment_max_bytes=1_000_000)
    journal = PeerJournal(tmp_path / "state", policy=policy)
    ev1 = StoredEvent(1, 1.0, "task_update", {"task_id": "t1", "status": "open"})
    ev2 = StoredEvent(2, 2.0, "task_update", {"task_id": "t2", "status": "open"})
    ev3 = StoredEvent(3, 3.0, "task_update", {"task_id": "t3", "status": "open"})
    journal.append_events("hub-b", [ev1, ev2, ev3])
    journal.create_checkpoint()
    prune_before_checkpoint(journal)
    assert journal.segment_state("hub-b").manifest.base_last_seq == 3

    lagging = JournalReplayFollower(cursors={"hub-b": 1}, anchors=())

    async def fetcher(_after_seq: int) -> Sequence[StoredEvent]:
        return [ev2, ev3]

    with pytest.raises(JournalIntegrityError, match="pruned through seq 3"):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=10,
            follower=lagging,
            journal=journal,
            fetcher=fetcher,
            budget=DrainBudget(),
        )


async def test_full_overlap_page_without_follower_progress_raises_protocol_error(
    tmp_path: Path,
) -> None:
    """Defense-in-depth progress check refuses a full overlap page if the follower stalls."""
    journal = PeerJournal(tmp_path / "state")
    ev1 = StoredEvent(1, 1.0, "task_update", {"task_id": "t1", "status": "open"})
    ev2 = StoredEvent(2, 2.0, "task_update", {"task_id": "t2", "status": "open"})
    journal.append_events("hub-b", [ev1, ev2])

    class _StalledFollower:
        async def poll(self, peer_id: str, fetch: EventFetcher) -> ObservedState:
            await fetch(self.cursor(peer_id))
            return JournalReplayFollower().observed()

        def cursor(self, peer_id: str) -> int:
            del peer_id
            return 1

    async def fetcher(_after_seq: int) -> Sequence[StoredEvent]:
        await asyncio.sleep(0)
        return [ev2]

    with pytest.raises(PeerDrainProtocolError, match="without cursor progress"):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=1,
            follower=_StalledFollower(),
            journal=journal,
            fetcher=fetcher,
            budget=DrainBudget(),
        )


async def test_a_wire_overlap_differing_only_in_an_unserved_field_is_no_disagreement(
    tmp_path: Path,
) -> None:
    """The view hides a field the owner never serves on both sides, as Core's follower does."""
    journal = PeerJournal(tmp_path / "state")
    journal.append_events(
        "hub-b",
        [
            StoredEvent(1, 1.0, "task_update", {"task_id": "t1", "status": "open"}),
            StoredEvent(
                2, 2.0, "task_update", {"task_id": "t2", "status": "open", "via_peer": "hub-z"}
            ),
        ],
    )
    lagging = JournalReplayFollower(cursors={"hub-b": 1}, anchors=())
    reread = StoredEvent(
        2, 2.0, "task_update", {"task_id": "t2", "status": "open", "via_peer": "hub-other"}
    )
    fresh = StoredEvent(3, 3.0, "task_update", {"task_id": "t3", "status": "open"})

    async def fetcher(_after_seq: int) -> Sequence[StoredEvent]:
        return [reread, fresh]

    result = await drain_peer(
        peer_id="hub-b",
        batch_limit=10,
        follower=lagging,
        journal=journal,
        fetcher=fetcher,
        budget=DrainBudget(),
    )

    assert result.new_events == 1
    assert journal.cursor("hub-b") == lagging.cursor("hub-b") == 3
    assert "via_peer" not in repr(lagging.observed())


async def test_a_reread_unknown_kind_is_compared_as_its_stub_on_both_sides(
    tmp_path: Path,
) -> None:
    """An unknown kind kept as served is compared as the stub, as Core's follower sees it."""
    journal = PeerJournal(tmp_path / "state")
    kept = StoredEvent(2, 2.0, "mailbox_watermark_v_next", {"watermark": 41})
    journal.append_events(
        "hub-b",
        [StoredEvent(1, 1.0, "task_update", {"task_id": "t1", "status": "open"}), kept],
    )
    lagging = JournalReplayFollower(cursors={"hub-b": 1}, anchors=())
    served_again = StoredEvent(2, 2.0, "mailbox_watermark_v_next", {"watermark": 42})
    fresh = StoredEvent(3, 3.0, "task_update", {"task_id": "t3", "status": "open"})

    async def fetcher(_after_seq: int) -> Sequence[StoredEvent]:
        return [served_again, fresh]

    result = await drain_peer(
        peer_id="hub-b",
        batch_limit=10,
        follower=lagging,
        journal=journal,
        fetcher=fetcher,
        budget=DrainBudget(),
    )

    assert result.new_events == 1
    assert journal.read_events("hub-b")[1] == kept
    assert lagging.cursor("hub-b") == 3
