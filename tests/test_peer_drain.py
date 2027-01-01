# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — bounded peer-drain tests
"""Prove budgets, resumability, strict progress, and transport timeout."""

import asyncio

import pytest
from synapse_channel.core.multihub_follower import MultiHubFollower, store_fetcher
from synapse_channel.core.persistence import EventStore, StoredEvent

from hang_guard import HANG_GUARD_SECONDS
from journal_test_support import event
from synapse_fleet.peer_drain import (
    MAX_WARNED_UNKNOWN_KINDS,
    DrainBudget,
    PeerDrainProtocolError,
    _warn_forward_compatible_kinds,
    drain_peer,
)
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal


def _limited_store_fetcher(store, limit):
    fetch = store_fetcher(store)

    async def limited(after_seq):
        return list(await fetch(after_seq))[:limit]

    return limited


async def _drain(store, journal, follower, *, limit=2, budget=None):
    return await drain_peer(
        peer_id="hub-b",
        batch_limit=limit,
        follower=follower,
        journal=journal,
        fetcher=_limited_store_fetcher(store, limit),
        budget=budget or DrainBudget(),
    )


async def test_real_event_store_drains_to_a_short_page(tmp_path):
    store = EventStore(tmp_path / "peer.db")
    for index in range(5):
        store.append("task_update", {"index": index})
    journal = PeerJournal(tmp_path / "state")
    follower = MultiHubFollower()
    try:
        result = await _drain(store, journal, follower)
    finally:
        store.close()

    assert result.pages == 3
    assert result.new_events == 5
    assert result.caught_up is True
    assert result.exhausted_reason is None
    assert journal.cursor("hub-b") == follower.cursor("hub-b") == 5


async def test_successful_empty_poll_persists_the_observed_peer(tmp_path):
    store = EventStore(tmp_path / "empty-peer.db")
    journal = PeerJournal(tmp_path / "state")
    follower = MultiHubFollower()
    try:
        result = await _drain(store, journal, follower)
    finally:
        store.close()

    assert result.caught_up is True
    assert result.new_events == 0
    assert journal.peers() == ["hub-b"]
    assert journal.cursor("hub-b") == follower.cursor("hub-b") == 0
    assert journal.inspect("hub-b").healthy is True


async def test_page_budget_is_resumable_without_duplicates(tmp_path):
    store = EventStore(tmp_path / "peer.db")
    for index in range(7):
        store.append("task_update", {"index": index})
    journal = PeerJournal(tmp_path / "state")
    follower = MultiHubFollower()
    budget = DrainBudget(max_pages=2, max_events=100, max_seconds=5.0)
    try:
        first = await _drain(store, journal, follower, budget=budget)
        second = await _drain(store, journal, follower, budget=budget)
    finally:
        store.close()

    assert first.caught_up is False
    assert first.exhausted_reason == "pages"
    assert first.pages == 2
    assert first.new_events == 4
    assert second.caught_up is True
    assert second.new_events == 3
    assert [stored.seq for stored in journal.read_events("hub-b")] == list(range(1, 8))


async def test_event_budget_journals_only_the_durable_prefix(tmp_path):
    store = EventStore(tmp_path / "peer.db")
    for index in range(5):
        store.append("task_update", {"index": index})
    journal = PeerJournal(tmp_path / "state")
    follower = MultiHubFollower()
    budget = DrainBudget(max_pages=10, max_events=3, max_seconds=5.0)
    try:
        first = await _drain(store, journal, follower, limit=5, budget=budget)
        second = await _drain(store, journal, follower, limit=5, budget=budget)
    finally:
        store.close()

    assert first.exhausted_reason == "events"
    assert first.new_events == 3
    assert journal.cursor("hub-b") == follower.cursor("hub-b") == 5
    assert second.caught_up is True
    assert second.new_events == 2
    assert [stored.seq for stored in journal.read_events("hub-b")] == [1, 2, 3, 4, 5]


async def test_exact_full_page_event_budget_is_reported_as_partial(tmp_path):
    store = EventStore(tmp_path / "peer.db")
    for index in range(4):
        store.append("task_update", {"index": index})
    journal = PeerJournal(tmp_path / "state")
    follower = MultiHubFollower()
    try:
        result = await _drain(
            store,
            journal,
            follower,
            limit=2,
            budget=DrainBudget(max_pages=10, max_events=2, max_seconds=5.0),
        )
    finally:
        store.close()

    assert result.exhausted_reason == "events"
    assert result.pages == 1
    assert result.new_events == 2


async def test_elapsed_budget_is_rechecked_between_full_pages(tmp_path):
    readings = iter([0.0, 0.0, 2.0, 2.0])

    async def full_page(_after_seq):
        return [event(1)]

    result = await drain_peer(
        peer_id="hub-b",
        batch_limit=1,
        follower=MultiHubFollower(),
        journal=PeerJournal(tmp_path / "state"),
        fetcher=full_page,
        budget=DrainBudget(max_pages=10, max_events=10, max_seconds=1.0),
        elapsed_clock=lambda: next(readings),
    )

    assert result.exhausted_reason == "wall_time"
    assert result.pages == result.new_events == 1


async def test_repeated_full_duplicate_page_is_a_protocol_error(tmp_path):
    journal = PeerJournal(tmp_path / "state")
    follower = MultiHubFollower()
    journal.append_events("hub-b", [event(1)])

    async def replay(after_seq):
        return [event(1)] if after_seq == 0 else []

    await follower.poll("hub-b", replay)

    async def duplicate(_after_seq):
        return [event(1)]

    with pytest.raises(PeerDrainProtocolError, match="without cursor progress"):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=1,
            follower=follower,
            journal=journal,
            fetcher=duplicate,
            budget=DrainBudget(),
        )

    assert journal.cursor("hub-b") == follower.cursor("hub-b") == 1


async def test_oversized_page_is_refused_before_journal_write(tmp_path):
    journal = PeerJournal(tmp_path / "state")

    async def oversized(_after_seq):
        return [event(1), event(2)]

    with pytest.raises(PeerDrainProtocolError, match="above page limit"):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=1,
            follower=MultiHubFollower(),
            journal=journal,
            fetcher=oversized,
            budget=DrainBudget(),
        )

    assert journal.read_events("hub-b") == []


async def test_out_of_order_page_is_refused_whole(tmp_path):
    journal = PeerJournal(tmp_path / "state")

    async def out_of_order(_after_seq):
        return [event(2), event(1)]

    with pytest.raises(JournalIntegrityError, match="non-monotonic"):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=2,
            follower=MultiHubFollower(),
            journal=journal,
            fetcher=out_of_order,
            budget=DrainBudget(),
        )

    assert journal.read_events("hub-b") == []


async def test_blocked_fetch_returns_wall_time_partial_success(tmp_path):
    entered = asyncio.Event()

    async def blocked(_after_seq):
        entered.set()
        await asyncio.Event().wait()
        return []

    result = await drain_peer(
        peer_id="hub-b",
        batch_limit=10,
        follower=MultiHubFollower(),
        journal=PeerJournal(tmp_path / "state"),
        fetcher=blocked,
        budget=DrainBudget(max_seconds=0.02),
    )

    assert entered.is_set()
    assert result.caught_up is False
    assert result.exhausted_reason == "wall_time"
    assert result.pages == result.new_events == 0


async def test_cancelling_a_drain_cleans_up_the_inflight_fetch(tmp_path):
    entered = asyncio.Event()
    cleaned = asyncio.Event()

    async def blocked(_after_seq):
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            cleaned.set()

    task = asyncio.create_task(
        drain_peer(
            peer_id="hub-b",
            batch_limit=10,
            follower=MultiHubFollower(),
            journal=PeerJournal(tmp_path / "state"),
            fetcher=blocked,
            budget=DrainBudget(max_seconds=10.0),
        )
    )
    await asyncio.wait_for(entered.wait(), timeout=HANG_GUARD_SECONDS)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert cleaned.is_set()


async def test_transport_error_propagates_for_daemon_backoff(tmp_path):
    async def failed(_after_seq):
        raise ConnectionError("peer unavailable")

    with pytest.raises(ConnectionError, match="unavailable"):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=10,
            follower=MultiHubFollower(),
            journal=PeerJournal(tmp_path / "state"),
            fetcher=failed,
            budget=DrainBudget(),
        )


async def test_transport_timeout_is_not_misreported_as_budget_exhaustion(tmp_path):
    async def failed(_after_seq):
        raise TimeoutError("transport timed out")

    with pytest.raises(TimeoutError, match="transport timed out"):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=10,
            follower=MultiHubFollower(),
            journal=PeerJournal(tmp_path / "state"),
            fetcher=failed,
            budget=DrainBudget(max_seconds=1.0),
        )


async def test_nonfinite_elapsed_clock_is_refused(tmp_path):
    readings = iter([0.0, float("nan")])

    with pytest.raises(PeerDrainProtocolError, match="non-finite"):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=10,
            follower=MultiHubFollower(),
            journal=PeerJournal(tmp_path / "state"),
            fetcher=lambda _after_seq: asyncio.sleep(0, result=[]),
            budget=DrainBudget(),
            elapsed_clock=lambda: next(readings),
        )


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"max_pages": 0}, "max_pages"),
        ({"max_pages": True}, "max_pages"),
        ({"max_events": 0}, "max_events"),
        ({"max_seconds": 0.0}, "max_seconds"),
        ({"max_seconds": float("inf")}, "max_seconds"),
        ({"max_seconds": 10**400}, "max_seconds"),
        ({"max_seconds": True}, "max_seconds"),
    ],
)
def test_invalid_budgets_are_rejected(kwargs, match):
    with pytest.raises(ValueError, match=match):
        DrainBudget(**kwargs)


@pytest.mark.parametrize("batch_limit", [0, True, 10_001])
async def test_invalid_batch_limits_are_rejected(tmp_path, batch_limit):
    with pytest.raises(ValueError, match="batch_limit"):
        await drain_peer(
            peer_id="hub-b",
            batch_limit=batch_limit,
            follower=MultiHubFollower(),
            journal=PeerJournal(tmp_path / "state"),
            fetcher=lambda _after_seq: asyncio.sleep(0, result=[]),
            budget=DrainBudget(),
        )


async def test_forward_compatible_peer_kind_drains_and_warns_once(tmp_path, caplog):
    """A newer peer's unknown kind is stored, the cursor advances, and one warning fires.

    Real EventStore, real PeerJournal, real MultiHubFollower — the exact path the
    2026-07-10 mixed-version freeze took, now proving recovery instead of a frozen
    cursor. The ``warned`` accumulator suppresses the repeat a persistent kind would
    otherwise log every poll.
    """
    store = EventStore(tmp_path / "peer.db")
    store.append("task_update", {"index": 0})
    store.append("mailbox_watermark_v_next", {"watermark": 9})
    store.append("task_update", {"index": 1})
    journal = PeerJournal(tmp_path / "state")
    follower = MultiHubFollower()
    warned: set[str] = set()
    try:
        with caplog.at_level("WARNING", logger="synapse_fleet.drain"):
            result = await drain_peer(
                peer_id="hub-b",
                batch_limit=10,
                follower=follower,
                journal=journal,
                fetcher=_limited_store_fetcher(store, 10),
                budget=DrainBudget(),
                warned_unknown_kinds=warned,
            )
            # A second identical drain must not re-warn the same kind.
            await drain_peer(
                peer_id="hub-b",
                batch_limit=10,
                follower=follower,
                journal=journal,
                fetcher=_limited_store_fetcher(store, 10),
                budget=DrainBudget(),
                warned_unknown_kinds=warned,
            )
    finally:
        store.close()

    assert result.caught_up is True
    assert journal.cursor("hub-b") == follower.cursor("hub-b") == 3
    stored_kinds = [stored.kind for stored in journal.read_events("hub-b")]
    assert "mailbox_watermark_v_next" in stored_kinds
    warnings = [r for r in caplog.records if "mailbox_watermark_v_next" in r.getMessage()]
    assert len(warnings) == 1, "the forward-compatible kind must warn exactly once"
    assert warned == {"mailbox_watermark_v_next"}


def test_forward_compatible_warning_memory_is_bounded(caplog):
    events = [
        StoredEvent(index + 1, float(index + 1), f"future_kind_{index:03d}", {})
        for index in range(MAX_WARNED_UNKNOWN_KINDS + 1)
    ]
    warned: set[str] = set()

    with caplog.at_level("WARNING", logger="synapse_fleet.drain"):
        _warn_forward_compatible_kinds("hub-b", events, warned)
        first_log_count = len(caplog.records)
        _warn_forward_compatible_kinds(
            "hub-b",
            [StoredEvent(999, 999.0, "one_more_future_kind", {})],
            warned,
        )

    assert len(warned) == MAX_WARNED_UNKNOWN_KINDS + 1
    assert "" in warned  # structurally impossible sentinel records saturation
    assert first_log_count == MAX_WARNED_UNKNOWN_KINDS + 1
    assert len(caplog.records) == first_log_count
    assert "suppressing further per-kind warnings" in caplog.records[-1].getMessage()
