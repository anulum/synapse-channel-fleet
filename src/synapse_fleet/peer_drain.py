# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — bounded, progress-checked peer drains
"""Drain one peer within page, event, and elapsed-time limits."""

from __future__ import annotations

import asyncio
import logging
import math
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal, Protocol

from synapse_channel.federation_api.models import (
    JournalInstance,
    StoredEvent,
)
from synapse_channel.federation_api.peers import (
    EventFetcher,
    ObservedState,
)

from synapse_fleet.journal_codec import (
    JournalIntegrityError,
    canonical_event_json,
    unknown_kinds,
    validate_event_batch,
)
from synapse_fleet.journal_public_view import journalled_events, pair_view, viewed_events
from synapse_fleet.peer_journal import PeerJournal

_LOGGER = logging.getLogger("synapse_fleet.drain")

DEFAULT_MAX_DRAIN_PAGES = 16
DEFAULT_MAX_DRAIN_EVENTS = 5_000
DEFAULT_MAX_DRAIN_SECONDS = 10.0
MAX_WARNED_UNKNOWN_KINDS = 64
"""Maximum distinct forward-compatible kinds remembered per peer process."""

_WARNING_CAP_REACHED = ""
"""Internal sentinel; an empty event kind is structurally invalid."""

DrainExhaustion = Literal["pages", "events", "wall_time"]
ElapsedClock = Callable[[], float]


class ObservedFollower(Protocol):
    """Follower surface required by bounded durable peer drains."""

    async def poll(self, peer_id: str, fetch: EventFetcher) -> ObservedState:
        """Consume one fetched peer suffix and return the observed fold."""
        ...

    def cursor(self, peer_id: str) -> int:
        """Return the highest peer sequence consumed so far."""
        ...


class PeerDrainProtocolError(RuntimeError):
    """A peer page violates the bounded forward-progress contract."""


@dataclass(frozen=True)
class DrainBudget:
    """Per-peer work limits for one scheduler cycle.

    Attributes
    ----------
    max_pages : int, default=DEFAULT_MAX_DRAIN_PAGES
        Maximum completed fetch pages per cycle.
    max_events : int, default=DEFAULT_MAX_DRAIN_EVENTS
        Maximum newly journalled events per cycle.
    max_seconds : float, default=DEFAULT_MAX_DRAIN_SECONDS
        Maximum elapsed seconds spent on the peer per cycle, including a
        blocked fetch.

    Raises
    ------
    ValueError
        If an integer limit is a boolean or is not positive, or if the time
        limit is non-numeric, non-finite, or not positive.
    """

    max_pages: int = DEFAULT_MAX_DRAIN_PAGES
    max_events: int = DEFAULT_MAX_DRAIN_EVENTS
    max_seconds: float = DEFAULT_MAX_DRAIN_SECONDS

    def __post_init__(self) -> None:
        """Validate every budget without truthiness or numeric coercion."""
        for name, value in (("max_pages", self.max_pages), ("max_events", self.max_events)):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if (
            isinstance(self.max_seconds, bool)
            or not isinstance(self.max_seconds, (int, float))
            or not math.isfinite(self.max_seconds)
            or self.max_seconds <= 0
        ):
            raise ValueError("max_seconds must be a positive finite number")


@dataclass(frozen=True)
class PeerDrainResult:
    """Outcome of one bounded peer drain.

    Attributes
    ----------
    pages : int
        Completed peer pages.
    new_events : int
        Events durably appended during this cycle.
    caught_up : bool
        Whether a short page proved that the peer had no more events at the
        time of the fetch.
    exhausted_reason : DrainExhaustion | None
        Budget that stopped a resumable partial success; ``None`` only when
        caught up.
    elapsed_seconds : float
        Non-negative elapsed duration of the drain.
    """

    pages: int
    new_events: int
    caught_up: bool
    exhausted_reason: DrainExhaustion | None
    elapsed_seconds: float


@dataclass
class _PageObservation:
    raw_size: int = 0
    new_events: int = 0
    truncated: bool = False


def _elapsed(clock: ElapsedClock, started_at: float) -> float:
    """Return a finite non-negative elapsed duration."""
    elapsed = clock() - started_at
    if not math.isfinite(elapsed):
        raise PeerDrainProtocolError("elapsed clock returned a non-finite duration")
    return max(0.0, elapsed)


def _result(
    *,
    pages: int,
    new_events: int,
    caught_up: bool,
    exhausted_reason: DrainExhaustion | None,
    clock: ElapsedClock,
    started_at: float,
) -> PeerDrainResult:
    """Build one result from the current counters."""
    return PeerDrainResult(
        pages=pages,
        new_events=new_events,
        caught_up=caught_up,
        exhausted_reason=exhausted_reason,
        elapsed_seconds=_elapsed(clock, started_at),
    )


async def _poll_before_deadline(
    follower: ObservedFollower,
    peer_id: str,
    fetcher: EventFetcher,
    timeout: float,
) -> bool:
    """Poll once, distinguishing scheduler expiry from transport timeout."""
    task = asyncio.create_task(follower.poll(peer_id, fetcher))
    try:
        done, _pending = await asyncio.wait((task,), timeout=timeout)
        if task not in done:
            return False
        await task
        return True
    finally:
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def _warn_forward_compatible_kinds(
    peer_id: str,
    events: Sequence[StoredEvent],
    warned: set[str] | None,
) -> None:
    """Log once, at WARNING, that a peer sent a kind this core cannot interpret.

    The events are still stored as served and forwarded — a newer peer is
    expected, not a fault — but an operator must know the local build is behind
    the fleet, and reads them only as the withheld stub of its public view. A
    supplied ``warned`` set suppresses repeats so a persistent kind does not
    flood the log every poll.
    """
    fresh = sorted(unknown_kinds(events))
    if warned is not None:
        if _WARNING_CAP_REACHED in warned:
            return
        fresh = [kind for kind in fresh if kind not in warned]
        remaining = max(0, MAX_WARNED_UNKNOWN_KINDS - len(warned))
        remembered = fresh[:remaining]
        warned.update(remembered)
    else:
        remembered = fresh
    for kind in remembered:
        _LOGGER.warning(
            "peer %r sent forward-compatible event kind %r this core does not "
            "interpret; storing and forwarding it as served, and reading it only as "
            "the withheld stub of this core's public view. Upgrade the fleet core "
            "to interpret it.",
            peer_id,
            kind,
        )
    if warned is not None and len(fresh) > len(remembered):
        warned.add(_WARNING_CAP_REACHED)
        _LOGGER.warning(
            "peer %r sent more than %d distinct forward-compatible event kinds; "
            "suppressing further per-kind warnings for this process while continuing "
            "to store and forward structurally valid events",
            peer_id,
            MAX_WARNED_UNKNOWN_KINDS,
        )


def _observed_journal_instance(peer_id: str, fetcher: EventFetcher) -> JournalInstance | None:
    """Return the journal instance the fetcher saw on its last completed read.

    A fetcher that exposes nothing reports ``None``. Verification is never
    switched off by the attribute's absence: a bound peer whose fetcher reports
    nothing is refused by the journal as having stopped reporting its instance.
    """
    observed = getattr(fetcher, "last_journal_instance", None)
    if observed is not None and not isinstance(observed, JournalInstance):
        raise PeerDrainProtocolError(
            f"peer {peer_id!r} fetcher reported a journal instance that is not one"
        )
    return observed


def _durable_overlap_for_follower(
    journal: PeerJournal,
    peer_id: str,
    *,
    after_seq: int,
    durable_before: int,
    wire_overlap: Sequence[StoredEvent],
) -> list[StoredEvent]:
    """Return verified durable catch-up events and reject wire disagreement.

    A lagging follower (``after_seq < durable_before``) never receives wire
    events for sequences already at or below the durable cursor. Instead, the
    public view of any overlapping wire event must match the public view of the
    locally verified durable event byte for byte in canonical JSON, and only
    the views of locally retained durable events are forwarded to the follower.
    A durable row journalled raw, before its owner served the view, therefore
    agrees with the viewed row the owner serves for it again.
    """
    if after_seq == durable_before:
        return []
    state = journal.segment_state(peer_id)
    if state.manifest.base_last_seq > after_seq:
        raise JournalIntegrityError(
            f"durable journal for {peer_id!r} pruned through seq "
            f"{state.manifest.base_last_seq}; cannot replay past cursor {after_seq}"
        )
    durable_events = journal.read_events(peer_id)
    durable_overlap = viewed_events(
        event for event in durable_events if after_seq < event.seq <= durable_before
    )
    if wire_overlap:
        durable_by_seq = {event.seq: event for event in durable_overlap}
        for event in wire_overlap:
            durable = durable_by_seq.get(event.seq)
            if durable is None or not _same_row(durable, event, peer_id=peer_id):
                raise JournalIntegrityError(
                    f"peer {peer_id!r} sent event seq {event.seq} disagreeing with durable journal"
                )
    # The pair view only decides the comparison: the follower receives each durable
    # row as it is stored, never a copy downgraded because the wire copy lacked a field.
    return durable_overlap


def _same_row(durable: StoredEvent, wire: StoredEvent, *, peer_id: str) -> bool:
    """Return whether a durable row and its re-served copy agree under their pair view."""
    view = pair_view(durable, wire)
    (durable_view,) = viewed_events((durable,), view=view)
    (wire_view,) = viewed_events((wire,), view=view)
    durable_json = canonical_event_json(
        durable_view, peer_id=peer_id, location=f"durable event seq {durable.seq}"
    )
    wire_json = canonical_event_json(
        wire_view, peer_id=peer_id, location=f"overlap event seq {wire.seq}"
    )
    return durable_json == wire_json


async def drain_peer(
    *,
    peer_id: str,
    batch_limit: int,
    follower: ObservedFollower,
    journal: PeerJournal,
    fetcher: EventFetcher,
    budget: DrainBudget,
    elapsed_clock: ElapsedClock = time.monotonic,
    warned_unknown_kinds: set[str] | None = None,
) -> PeerDrainResult:
    """Drain one peer until caught up or a work budget is exhausted.

    Every fetched page is validated whole for strict structure, monotonic
    positive sequence order, and cursor progression before any durable write or
    follower delivery, and is checked against the peer's journal-instance
    binding, an empty page included. The public view of each validated event of
    a known kind is what is journalled, so a mirror holds no private field even
    from an owner that predates the view; a kind this core does not know is
    journalled as served. Overlaps are compared, and the follower folds, as views.
    Each completed page is journalled before the follower consumes it, and the
    follower receives only verified durable events — never
    unvalidated wire events at or below the durable cursor. When an event limit
    cuts a page, the follower sees only the durable prefix, so its cursor never
    leads the journal. A full page that advances neither cursor is a protocol
    error rather than an unbounded loop.

    Parameters
    ----------
    peer_id : str
        Peer journal and follower key.
    batch_limit : int
        Configured maximum events in one transport page.
    follower : ObservedFollower
        In-memory observed-state follower.
    journal : PeerJournal
        Crash-consistent durable mirror.
    fetcher : EventFetcher
        Peer transport returning events after the supplied cursor.
    budget : DrainBudget
        Per-cycle page, new-event, and elapsed-time limits.
    elapsed_clock : ElapsedClock, default=time.monotonic
        Monotonic elapsed-time source.
    warned_unknown_kinds : set[str] | None, default=None
        Accumulator of forward-compatible peer kinds already warned about, so a
        newer peer's kind is stored, forwarded, and logged once rather than
        every page. ``None`` warns per occurrence; the daemon passes a per-peer
        set so the warning fires once per kind per process.

    Returns
    -------
    PeerDrainResult
        Caught-up or resumable partial-success result.

    Raises
    ------
    ValueError
        If ``batch_limit`` is not an integer within 1–10000.
    PeerDrainProtocolError
        If a peer exceeds the page limit, returns events at or below the
        requested cursor, repeats a full page without cursor progress, its
        fetcher reports a malformed journal instance, or the elapsed clock
        returns a non-finite duration.
    JournalIntegrityError
        Propagated when durable state, cursor invariants, overlapping wire
        events, an event page, or the peer's journal-instance binding violates
        the journal contract. Nothing of that page is appended then.
    Exception
        Propagated from the transport for the daemon to record as a failed
        attempt. Scheduler timeout is returned as a partial success instead.
    """
    if (
        isinstance(batch_limit, bool)
        or not isinstance(batch_limit, int)
        or not 1 <= batch_limit <= 10_000
    ):
        raise ValueError("batch_limit must be an integer within 1-10000")
    started_at = elapsed_clock()
    pages = 0
    new_events = 0

    while True:
        elapsed = _elapsed(elapsed_clock, started_at)
        remaining_seconds = budget.max_seconds - elapsed
        if remaining_seconds <= 0:
            return _result(
                pages=pages,
                new_events=new_events,
                caught_up=False,
                exhausted_reason="wall_time",
                clock=elapsed_clock,
                started_at=started_at,
            )
        remaining_events = budget.max_events - new_events

        durable_before = journal.cursor(peer_id)
        follower_before = follower.cursor(peer_id)
        page = _PageObservation()

        async def journaling_fetch(
            after_seq: int,
            _page: _PageObservation = page,
            _durable_before: int = durable_before,
            _remaining_events: int = remaining_events,
        ) -> Sequence[StoredEvent]:
            raw_events = list(await fetcher(after_seq))
            observed_instance = _observed_journal_instance(peer_id, fetcher)
            _page.raw_size = len(raw_events)
            if _page.raw_size > batch_limit:
                raise PeerDrainProtocolError(
                    f"peer {peer_id!r} returned {_page.raw_size} events above page limit "
                    f"{batch_limit}"
                )
            validated = journalled_events(validate_event_batch(peer_id, raw_events, after_seq=0))
            if after_seq > _durable_before:
                raise JournalIntegrityError(
                    f"follower cursor {after_seq} leads durable journal cursor "
                    f"{_durable_before} for {peer_id!r}"
                )
            if validated and validated[0].seq <= after_seq:
                if (
                    _page.raw_size == batch_limit
                    and after_seq == _durable_before
                    and validated[-1].seq <= _durable_before
                ):
                    raise PeerDrainProtocolError(
                        f"peer {peer_id!r} repeated a full page without cursor progress"
                    )
                raise PeerDrainProtocolError(
                    f"peer {peer_id!r} returned event seq {validated[0].seq} at or below "
                    f"requested cursor {after_seq}"
                )
            wire_overlap = [event for event in validated if event.seq <= _durable_before]
            fresh = [event for event in validated if event.seq > _durable_before]
            durable_overlap = _durable_overlap_for_follower(
                journal,
                peer_id,
                after_seq=after_seq,
                durable_before=_durable_before,
                wire_overlap=wire_overlap,
            )
            accepted = fresh[:_remaining_events]
            _page.truncated = len(accepted) < len(fresh)
            if accepted:
                _warn_forward_compatible_kinds(peer_id, accepted, warned_unknown_kinds)
            # Every completed page, an empty one included, is checked against the
            # peer's binding: a replaced peer journal whose sequence restarted below
            # the cursor returns no event at all and must still stop the drain.
            journal.append_events(
                peer_id,
                accepted,
                journal_instance=observed_instance,
                verify_journal_instance=True,
            )
            _page.new_events = len(accepted)
            return [*durable_overlap, *accepted]

        completed = await _poll_before_deadline(
            follower,
            peer_id,
            journaling_fetch,
            remaining_seconds,
        )
        if not completed:
            return _result(
                pages=pages,
                new_events=new_events,
                caught_up=False,
                exhausted_reason="wall_time",
                clock=elapsed_clock,
                started_at=started_at,
            )

        pages += 1
        new_events += page.new_events
        durable_after = journal.cursor(peer_id)
        follower_after = follower.cursor(peer_id)
        if (
            page.raw_size == batch_limit
            and durable_after == durable_before
            and follower_after == follower_before
        ):
            raise PeerDrainProtocolError(
                f"peer {peer_id!r} repeated a full page without cursor progress"
            )
        if page.truncated:
            return _result(
                pages=pages,
                new_events=new_events,
                caught_up=False,
                exhausted_reason="events",
                clock=elapsed_clock,
                started_at=started_at,
            )
        if page.raw_size < batch_limit:
            return _result(
                pages=pages,
                new_events=new_events,
                caught_up=True,
                exhausted_reason=None,
                clock=elapsed_clock,
                started_at=started_at,
            )
        if new_events >= budget.max_events:
            return _result(
                pages=pages,
                new_events=new_events,
                caught_up=False,
                exhausted_reason="events",
                clock=elapsed_clock,
                started_at=started_at,
            )
        if pages >= budget.max_pages:
            return _result(
                pages=pages,
                new_events=new_events,
                caught_up=False,
                exhausted_reason="pages",
                clock=elapsed_clock,
                started_at=started_at,
            )
