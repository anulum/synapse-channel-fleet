# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — one history across an owner's upgrade to the public view
"""Witness that a peer mirrored raw, then served as views, forms one history.

The owner's journal holds claims with private accounting and a withheld kind.
An older Fleet journalled its rows raw and wrote a checkpoint with raw anchors;
then the owner upgraded and serves only the public view. The drain, the
follower and the next checkpoint must all treat the raw row and its view as the
same event, and nothing newly written may hold a private field.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_equivocation import MultiHubEquivocationError
from synapse_channel.core.multihub_follower import MultiHubFollower
from synapse_channel.core.multihub_public_view import is_withheld, public_event_view
from synapse_channel.core.persistence import EventStore, StoredEvent
from synapse_channel.core.state_models import TaskClaim
from synapse_channel.federation_api.models import (
    HubEvent,
)
from synapse_channel.federation_api.peers import (
    PUBLIC_VIEW_VERSIONS,
    ObservedState,
    fold_observed_state,
    merge_event_logs,
    tag_events,
)

from synapse_fleet import journal_checkpoint
from synapse_fleet.journal_checkpoint import JournalCheckpoint
from synapse_fleet.journal_codec import KNOWN_EVENT_KINDS, JournalIntegrityError
from synapse_fleet.journal_public_view import (
    MIRROR_VIEW,
    MIRROR_VIEWS,
    journalled_events,
    journalled_hub_events,
    viewed_events,
    viewed_hub_event,
    viewed_hub_events,
)
from synapse_fleet.journal_replay import JournalReplayFollower
from synapse_fleet.peer_drain import DrainBudget, drain_peer
from synapse_fleet.peer_journal import PeerJournal

PEER = "hub-b"
SECRET = "secret-"
"""Prefix of every private value in the owner's journal; no new write may hold it."""


def _claim(task_id: str, owner: str, *, at: float, status: str = "claimed") -> dict[str, object]:
    """Return a claim snapshot as Core journals it, private accounting included."""
    return TaskClaim(
        task_id=task_id,
        owner=owner,
        note="",
        claimed_at=at,
        lease_expires_at=at + 600.0,
        quota_principal=f"{SECRET}principal-{owner}",
        via_peer=f"{SECRET}forwarder",
        status=status,
    ).as_persisted_dict()


def _append_before_the_upgrade(store: EventStore) -> None:
    """Write rows 1-5, which an older Fleet mirrors raw."""
    store.append(EventKind.CLAIM, _claim("T1", "agent-a", at=1000.0), durable=True)
    store.append(EventKind.CHAT, {"payload": f"{SECRET}words"}, durable=True)
    store.append(
        EventKind.TASK_UPDATE,
        _claim("T1", "agent-a", at=1000.0, status="working"),
        durable=True,
    )
    store.append(EventKind.CLAIM, _claim("T2", "agent-b", at=1010.0), durable=True)
    store.append(EventKind.CHAT, {"payload": f"{SECRET}more words"}, durable=True)


def _append_after_the_upgrade(store: EventStore) -> None:
    """Write rows 6-7, which the upgraded owner serves only as views."""
    store.append(
        EventKind.TASK_UPDATE,
        _claim("T2", "agent-b", at=1010.0, status="working"),
        durable=True,
    )
    store.append(EventKind.LEDGER_TASK, {"task_id": "T3", "title": "next"}, durable=True)


def _raw_fetcher(store: EventStore):
    """Serve the owner's rows raw, as an owner before the public view did."""

    async def fetch(after_seq: int) -> Sequence[StoredEvent]:
        return store.read_since(after_seq)

    return fetch


def _viewed_fetcher(store: EventStore):
    """Serve the owner's rows as an upgraded owner does: the public view only."""

    async def fetch(after_seq: int) -> Sequence[StoredEvent]:
        return [public_event_view(event) for event in store.read_since(after_seq)]

    return fetch


def _viewed_fold(store: EventStore) -> dict[str, object]:
    """Return Core's fold over the public view of the owner's whole history."""
    tagged = tag_events(PEER, viewed_events(store.read_since(0)))
    return fold_observed_state(merge_event_logs(tagged)).to_dict()


def _holds_secret(value: object) -> bool:
    """Return whether any private value appears in ``value``'s representation."""
    return SECRET in repr(value)


def _older_fleet_mirror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[EventStore, PeerJournal, JournalCheckpoint]:
    """Return an owner store and the raw mirror and raw checkpoint an older Fleet wrote.

    The older Fleet journalled rows 1-3 raw, checkpointed them with raw anchors
    (Fleet before the view anchored whatever it held), then journalled rows 4-5
    raw. The owner then upgraded and appended rows 6-7.
    """
    store = EventStore(tmp_path / "owner.db")
    _append_before_the_upgrade(store)
    journal = PeerJournal(tmp_path / "state")
    journal.append_events(PEER, store.read_since(0)[:3])
    with monkeypatch.context() as older:
        older.setattr(journal_checkpoint, "journalled_hub_events", tuple)
        with journal.writer_lock("checkpoint"):
            raw_checkpoint = journal.create_checkpoint()
    journal.append_events(PEER, store.read_since(3))
    _append_after_the_upgrade(store)
    # The fixture is what it claims: raw private fields in both the journal and the anchors.
    assert _holds_secret(journal.read_events(PEER))
    assert _holds_secret(raw_checkpoint.anchors)
    assert raw_checkpoint.peers[PEER].cursor == 3
    assert journal.cursor(PEER) == 5
    return store, journal, raw_checkpoint


async def _drain_after_the_upgrade(
    store: EventStore, journal: PeerJournal, follower: JournalReplayFollower
) -> None:
    """Drain the upgraded owner once, with a follower seeded behind the durable cursor."""
    result = await drain_peer(
        peer_id=PEER,
        batch_limit=10,
        follower=follower,
        journal=journal,
        fetcher=_viewed_fetcher(store),
        budget=DrainBudget(),
    )
    assert result.caught_up is True
    assert result.new_events == 2


async def test_a_lagging_follower_drains_raw_durable_rows_against_their_viewed_reread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The drain's overlap check views the durable side, so a raw row equals its view."""
    store, journal, raw_checkpoint = _older_fleet_mirror(tmp_path, monkeypatch)
    try:
        follower = JournalReplayFollower.from_checkpoint(journal.verified_checkpoint())
        assert follower.cursor(PEER) == raw_checkpoint.peers[PEER].cursor == 3

        await _drain_after_the_upgrade(store, journal, follower)

        assert journal.cursor(PEER) == follower.cursor(PEER) == 7
        assert follower.observed().to_dict() == _viewed_fold(store)
        assert not _holds_secret(follower.observed().to_dict())
        durable = journal.read_events(PEER)
        # Sealed history is immutable and keeps what the older Fleet wrote; the rows
        # journalled now hold only the view.
        assert durable[5:] == viewed_events(store.read_since(5))
        assert not _holds_secret(durable[5:])
    finally:
        store.close()


async def test_a_follower_accepts_the_viewed_reread_of_rows_it_consumed_raw(
    tmp_path: Path,
) -> None:
    """Rows first consumed raw and re-read as views are duplicates, not equivocation."""
    store = EventStore(tmp_path / "owner.db")
    try:
        _append_before_the_upgrade(store)
        follower = JournalReplayFollower()
        await follower.poll(PEER, _raw_fetcher(store))
        assert follower.cursor(PEER) == 5
        _append_after_the_upgrade(store)

        async def reread(_after_seq: int) -> Sequence[StoredEvent]:
            return [public_event_view(event) for event in store.read_since(0)]

        observed = await follower.poll(PEER, reread)

        assert follower.cursor(PEER) == 7
        assert observed.to_dict() == _viewed_fold(store)
        assert not _holds_secret(follower.events_after(PEER, 0))
    finally:
        store.close()


async def test_a_follower_seeded_with_raw_anchors_accepts_their_viewed_reread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Raw checkpoint anchors are viewed when seeded, so their viewed re-read matches."""
    store, _journal, raw_checkpoint = _older_fleet_mirror(tmp_path, monkeypatch)
    try:
        follower = JournalReplayFollower.from_checkpoint(raw_checkpoint)
        anchors = [
            public_event_view(
                StoredEvent(
                    seq=anchor.seq, ts=anchor.ts, kind=anchor.kind, payload=dict(anchor.payload)
                )
            )
            for anchor in raw_checkpoint.anchors
        ]

        async def reread(_after_seq: int) -> Sequence[StoredEvent]:
            return [*anchors, *viewed_events(store.read_since(3))]

        observed = await follower.poll(PEER, reread)

        assert follower.cursor(PEER) == 7
        assert observed.to_dict() == _viewed_fold(store)
    finally:
        store.close()


async def test_a_changed_served_field_is_still_equivocation(tmp_path: Path) -> None:
    """The view hides only what the owner never serves: a changed public field refuses."""
    store = EventStore(tmp_path / "owner.db")
    try:
        _append_before_the_upgrade(store)
        follower = JournalReplayFollower()
        await follower.poll(PEER, _raw_fetcher(store))
        forged = store.read_since(0)[0]
        forged = StoredEvent(
            seq=forged.seq,
            ts=forged.ts,
            kind=forged.kind,
            payload={**forged.payload, "owner": "attacker"},
        )

        async def reread(_after_seq: int) -> Sequence[StoredEvent]:
            return [forged]

        with pytest.raises(JournalIntegrityError, match="equivocated at sequence 1"):
            await follower.poll(PEER, reread)
        assert follower.cursor(PEER) == 5
    finally:
        store.close()


async def test_the_first_checkpoint_after_the_upgrade_holds_only_the_view(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The next checkpoint anchors and folds views, verifies, and seeds the same history."""
    store, journal, raw_checkpoint = _older_fleet_mirror(tmp_path, monkeypatch)
    try:
        follower = JournalReplayFollower.from_checkpoint(journal.verified_checkpoint())
        await _drain_after_the_upgrade(store, journal, follower)

        with journal.writer_lock("checkpoint"):
            viewed_checkpoint = journal.create_checkpoint()

        assert not _holds_secret(viewed_checkpoint.to_bytes())
        assert viewed_checkpoint.peers[PEER].cursor == 7
        assert journal.verified_checkpoint() == viewed_checkpoint
        seeded = JournalReplayFollower.from_checkpoint(viewed_checkpoint)
        assert seeded.observed().to_dict() == _viewed_fold(store)
        # The raw checkpoint an older Fleet wrote still seeds a replay of the same history.
        replayed = JournalReplayFollower.from_checkpoint(raw_checkpoint)

        async def suffix(_after_seq: int) -> Sequence[StoredEvent]:
            return journal.read_events(PEER)[3:]

        assert (await replayed.poll(PEER, suffix)).to_dict() == _viewed_fold(store)
    finally:
        store.close()


async def test_a_withheld_row_keeps_the_mirror_contiguous_and_drops_its_payload(
    tmp_path: Path,
) -> None:
    """A raw owner's chat rows are journalled as withheld stubs at their own sequences."""
    store = EventStore(tmp_path / "owner.db")
    try:
        _append_before_the_upgrade(store)
        journal = PeerJournal(tmp_path / "state")
        result = await drain_peer(
            peer_id=PEER,
            batch_limit=10,
            follower=JournalReplayFollower(),
            journal=journal,
            fetcher=_raw_fetcher(store),
            budget=DrainBudget(),
        )
        assert result.new_events == 5
        durable = journal.read_events(PEER)
        assert [event.seq for event in durable] == [1, 2, 3, 4, 5]
        chats = [event for event in durable if event.kind == EventKind.CHAT]
        assert [event.seq for event in chats] == [2, 5]
        assert all(is_withheld(event) for event in chats)
        assert chats[0].payload == {"_withheld": MIRROR_VIEW}
        assert not _holds_secret(durable)
    finally:
        store.close()


async def test_a_payload_change_behind_a_stub_is_no_equivocation_as_in_core() -> None:
    """Fleet's follower and Core's own follower agree on a stub and on a forged claim."""
    first = [
        StoredEvent(seq=1, ts=1.0, kind=EventKind.CHAT, payload={"payload": "a"}),
        StoredEvent(seq=2, ts=2.0, kind=EventKind.TASK_UPDATE, payload={"task_id": "T1"}),
    ]
    behind_the_stub = [
        StoredEvent(seq=1, ts=1.0, kind=EventKind.CHAT, payload={"payload": "b"}),
        *first[1:],
    ]
    forged = [
        first[0],
        StoredEvent(seq=2, ts=2.0, kind=EventKind.TASK_UPDATE, payload={"task_id": "T9"}),
    ]

    def serve(events: list[StoredEvent]):
        async def fetch(_after_seq: int) -> Sequence[StoredEvent]:
            return events

        return fetch

    fleet = JournalReplayFollower()
    core = MultiHubFollower()
    await fleet.poll(PEER, serve(first))
    await core.poll(PEER, serve(first))
    fleet_state = await fleet.poll(PEER, serve(behind_the_stub))
    core_state = await core.poll(PEER, serve(behind_the_stub))
    assert isinstance(fleet_state, ObservedState)
    assert fleet_state.to_dict() == core_state.to_dict()

    with pytest.raises(JournalIntegrityError, match="equivocated at sequence 2"):
        await fleet.poll(PEER, serve(forged))
    with pytest.raises(MultiHubEquivocationError):
        await core.poll(PEER, serve(forged))


def test_the_mirror_view_is_cores_public_view_version_three() -> None:
    """Pin the views a mirror commits, so a Core view change is a reviewed Fleet change."""
    assert MIRROR_VIEW == "public-v3"
    assert MIRROR_VIEWS == ("public-v2", "public-v3")
    assert set(MIRROR_VIEWS) <= set(PUBLIC_VIEW_VERSIONS)  # Core still serves both frozen views


def test_the_view_helpers_keep_identity_and_return_unchanged_events_as_is() -> None:
    """A changed event keeps its identity; an unchanged event is the same object."""
    raw = HubEvent(
        hub_id=PEER,
        seq=4,
        ts=4.0,
        kind=EventKind.CLAIM,
        payload={"task_id": "T1", "owner": "agent-a", "via_peer": f"{SECRET}forwarder"},
    )
    public = HubEvent(
        hub_id=PEER, seq=5, ts=5.0, kind=EventKind.LEDGER_TASK, payload={"task_id": "T1"}
    )

    viewed = viewed_hub_event(raw)
    assert (viewed.hub_id, viewed.seq, viewed.ts, viewed.kind) == (PEER, 4, 4.0, EventKind.CLAIM)
    assert viewed.payload == {"task_id": "T1", "owner": "agent-a"}
    assert viewed_hub_event(public) is public
    assert viewed_hub_events([raw, public]) == (viewed, public)
    stored = StoredEvent(seq=5, ts=5.0, kind=EventKind.LEDGER_TASK, payload={"task_id": "T1"})
    assert viewed_events([stored])[0] is stored


@pytest.mark.parametrize("kind", sorted(KNOWN_EVENT_KINDS))
def test_every_known_kind_from_a_raw_owner_is_journalled_as_its_view(kind: str) -> None:
    """Pin the privacy premise: a row of any kind this Core knows is journalled viewed."""
    raw = StoredEvent(
        seq=1,
        ts=1.0,
        kind=kind,
        payload={
            "task_id": "T1",
            "request_key": f"{SECRET}request",
            "quota_principal": f"{SECRET}principal",
        },
    )

    (journalled,) = journalled_events([raw])

    assert journalled == public_event_view(raw, version=MIRROR_VIEW)
    # Only ledger_task is served whole (a causal parent references its complete
    # content); every other known kind loses the request key at least.
    assert (journalled == raw) is (kind == EventKind.LEDGER_TASK)


async def test_a_raw_owners_claim_is_journalled_viewed_not_verbatim(tmp_path: Path) -> None:
    """A pre-view owner's claim reaches the durable mirror without its private accounting."""
    store = EventStore(tmp_path / "owner.db")
    try:
        store.append(EventKind.CLAIM, _claim("T1", "agent-a", at=1000.0), durable=True)
        (raw,) = store.read_since(0)
        journal = PeerJournal(tmp_path / "state")
        await drain_peer(
            peer_id=PEER,
            batch_limit=10,
            follower=JournalReplayFollower(),
            journal=journal,
            fetcher=_raw_fetcher(store),
            budget=DrainBudget(),
        )
        (durable,) = journal.read_events(PEER)
        assert durable == public_event_view(raw, version=MIRROR_VIEW)
        assert durable != raw
        assert not _holds_secret(durable)
    finally:
        store.close()


_UNKNOWN_KIND = "mailbox_watermark_v_next"


async def test_an_unknown_kind_is_journalled_and_anchored_as_served(tmp_path: Path) -> None:
    """A newer owner's kind is kept as served, folded as the stub, and kept as an opaque anchor."""
    served = [
        StoredEvent(seq=1, ts=1.0, kind=EventKind.LEDGER_TASK, payload={"task_id": "T1"}),
        StoredEvent(seq=2, ts=2.0, kind=_UNKNOWN_KIND, payload={"watermark": 41}),
    ]

    async def newer_owner(after_seq: int) -> Sequence[StoredEvent]:
        return [event for event in served if event.seq > after_seq]

    journal = PeerJournal(tmp_path / "state")
    follower = JournalReplayFollower()
    await drain_peer(
        peer_id=PEER,
        batch_limit=10,
        follower=follower,
        journal=journal,
        fetcher=newer_owner,
        budget=DrainBudget(),
    )

    assert journal.read_events(PEER) == served
    (folded,) = [event for event in follower.events_after(PEER, 0) if event.kind == _UNKNOWN_KIND]
    assert folded.payload == {"_withheld": MIRROR_VIEW}
    with journal.writer_lock("checkpoint"):
        checkpoint = journal.create_checkpoint()
    opaque = HubEvent(hub_id=PEER, seq=2, ts=2.0, kind=_UNKNOWN_KIND, payload={"watermark": 41})
    assert opaque in checkpoint.anchors
    assert journalled_hub_events([opaque]) == (opaque,)
