# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the public view of mirrored peer events
"""Apply Core's public multi-hub view to the events a Fleet mirror holds.

A peer hub serves its journal to followers through Core's public view: claim
snapshots lose their private accounting, operation records lose their request
key, and every kind without a named follower consumer becomes a constant
withheld stub. A hub that predates the view served its rows raw, so a mirror
may hold raw rows from before its peer upgraded and viewed rows after it.

Fleet therefore holds and reads only the view:

- the drain journals, and a checkpoint anchors, the view of every event of a
  kind this Core knows (see :func:`journalled_events`);
- the follower fingerprints and folds the view of every event, anchors included;
- every reader that renders or exports mirrored rows reads the view of every row;
- source and mirror Merkle roots commit the view and name it in their receipts.

The view is idempotent, so an older raw row and the viewed row a newer owner
serves for it become the same event here.

Fleet holds ``public-v3`` and still reads ``public-v2``. The two views differ in
one field that carries information: ``dead_lettered`` on an immediate delivery
receipt, which Core writes on every such receipt. A withheld stub also names
its view, but the stub is fixed by the kind and the view, so applying one view
to both sides of a comparison gives equal stubs. An immediate receipt without
the flag was therefore served or stored under ``public-v2`` (or written raw
before Core wrote the flag), and every other row reads the same under both
views. :func:`effective_view` reads this from the row itself, so a mirror needs
no record of when its peer or Fleet changed views: a comparison of two copies
of one row uses :func:`pair_view`, and a commitment over a range uses
:func:`range_view`.

A kind this Core does not know is journalled and anchored exactly as served,
and only read through the view. Only a newer owner can send such a kind, and a
newer owner has already applied its own view, so nothing private is kept; a
Fleet that later learns the kind can then read what that owner served. This
rests on Core never removing an event kind: an owner that predates the view
can only emit kinds this Core knows, so each of its rows is journalled viewed.
"""

from __future__ import annotations

from collections.abc import Iterable

from synapse_channel.federation_api.models import (
    EventKind,
    HubEvent,
    StoredEvent,
)
from synapse_channel.federation_api.peers import (
    PUBLIC_VIEW_VERSIONS,
    public_event_view,
)

from synapse_fleet.journal_codec import is_known_kind

MIRROR_VIEW: str = "public-v3"
"""The view a Fleet mirror journals: Core's public multi-hub view, version 3.

Core keeps every released view available, frozen, by version. Fleet names its view
explicitly instead of following Core's newest one, because a newer view changes what a
mirror commits; moving to it is a reviewed change with its receipt rules.
"""

LEGACY_MIRROR_VIEW: str = "public-v2"
"""The view rows journalled before ``public-v3`` were made under, still read and committed."""

MIRROR_VIEWS: tuple[str, ...] = (LEGACY_MIRROR_VIEW, MIRROR_VIEW)
"""Every view a Fleet mirror commitment may name."""

DEAD_LETTER_FLAG: str = "dead_lettered"
"""The one field by which ``public-v3`` differs from ``public-v2`` in what it serves."""

if not set(MIRROR_VIEWS) <= set(PUBLIC_VIEW_VERSIONS):
    raise RuntimeError(
        f"Fleet mirror views {MIRROR_VIEWS} are not all released Core views {PUBLIC_VIEW_VERSIONS}"
    )


def lacks_dead_letter_flag(event: StoredEvent | HubEvent) -> bool:
    """Return whether ``event`` is an immediate receipt served or stored without the flag.

    Parameters
    ----------
    event : StoredEvent | HubEvent
        One mirrored row, as stored or as fetched.

    Returns
    -------
    bool
        ``True`` for a ``delivery_receipt_immediate`` row whose payload has no
        ``dead_lettered`` key. Presence decides, not the value's type, so a
        present but malformed value is still compared and committed.
    """
    return (
        event.kind == EventKind.DELIVERY_RECEIPT_IMMEDIATE and DEAD_LETTER_FLAG not in event.payload
    )


def effective_view(event: StoredEvent | HubEvent) -> str:
    """Return the view one row can be read under without losing or inventing a field.

    Parameters
    ----------
    event : StoredEvent | HubEvent
        One mirrored row, as stored or as fetched.

    Returns
    -------
    str
        :data:`LEGACY_MIRROR_VIEW` for an immediate receipt without the flag,
        otherwise :data:`MIRROR_VIEW`.
    """
    return LEGACY_MIRROR_VIEW if lacks_dead_letter_flag(event) else MIRROR_VIEW


def pair_view(first: StoredEvent | HubEvent, second: StoredEvent | HubEvent) -> str:
    """Return the view two copies of one row are compared under.

    A copy stored without the flag and a copy re-served with it, or the reverse after
    an owner is rolled back, agree under :data:`LEGACY_MIRROR_VIEW`; two copies that
    both carry the flag are compared with it.

    Parameters
    ----------
    first : StoredEvent | HubEvent
        One copy of the event, in either order.
    second : StoredEvent | HubEvent
        The other copy of the event.

    Returns
    -------
    str
        :data:`LEGACY_MIRROR_VIEW` when either copy lacks the flag, otherwise
        :data:`MIRROR_VIEW`.
    """
    if lacks_dead_letter_flag(first) or lacks_dead_letter_flag(second):
        return LEGACY_MIRROR_VIEW
    return MIRROR_VIEW


def range_view(events: Iterable[StoredEvent]) -> str:
    """Return the view a commitment over ``events`` is made under.

    Parameters
    ----------
    events : Iterable[StoredEvent]
        Every row of the committed range.

    Returns
    -------
    str
        :data:`MIRROR_VIEW` when no row lacks the flag, an empty range included,
        otherwise :data:`LEGACY_MIRROR_VIEW`.
    """
    if any(lacks_dead_letter_flag(event) for event in events):
        return LEGACY_MIRROR_VIEW
    return MIRROR_VIEW


def viewed_events(events: Iterable[StoredEvent], *, view: str = MIRROR_VIEW) -> list[StoredEvent]:
    """Return the public view of each stored event, in the same order.

    Parameters
    ----------
    events : Iterable[StoredEvent]
        Peer events as fetched or as stored, raw or already viewed.
    view : str, default=MIRROR_VIEW
        One of :data:`MIRROR_VIEWS`; :data:`MIRROR_VIEW` by default.

    Returns
    -------
    list[StoredEvent]
        One viewed event per input event; an event the view leaves unchanged is
        returned as the same object.

    Raises
    ------
    ValueError
        If ``view`` is not one of :data:`MIRROR_VIEWS`.
    """
    _require_mirror_view(view)
    return [public_event_view(event, version=view) for event in events]


def _require_mirror_view(view: str) -> None:
    """Refuse a view a Fleet mirror does not commit."""
    if view not in MIRROR_VIEWS:
        known = ", ".join(MIRROR_VIEWS)
        raise ValueError(f"unknown mirror view {view!r}; known: {known}")


def viewed_hub_event(event: HubEvent, *, view: str = MIRROR_VIEW) -> HubEvent:
    """Return the public view of one hub-tagged event.

    Parameters
    ----------
    event : HubEvent
        A tagged peer event, raw or already viewed.
    view : str, default=MIRROR_VIEW
        One of :data:`MIRROR_VIEWS`; :data:`MIRROR_VIEW` by default.

    Returns
    -------
    HubEvent
        ``event`` itself when the view leaves it unchanged, otherwise the same
        identity, time and kind with the viewed payload.

    Raises
    ------
    ValueError
        If ``view`` is not one of :data:`MIRROR_VIEWS`.
    """
    _require_mirror_view(view)
    stored = StoredEvent(seq=event.seq, ts=event.ts, kind=event.kind, payload=dict(event.payload))
    viewed = public_event_view(stored, version=view)
    if viewed is stored:
        return event
    return HubEvent(
        hub_id=event.hub_id,
        seq=event.seq,
        ts=event.ts,
        kind=event.kind,
        payload=viewed.payload,
    )


def viewed_hub_events(events: Iterable[HubEvent]) -> tuple[HubEvent, ...]:
    """Return the public view of each hub-tagged event, in the same order.

    Parameters
    ----------
    events : Iterable[HubEvent]
        Tagged peer events, raw or already viewed.

    Returns
    -------
    tuple[HubEvent, ...]
        One viewed event per input event.
    """
    return tuple(viewed_hub_event(event) for event in events)


def journalled_events(events: Iterable[StoredEvent]) -> list[StoredEvent]:
    """Return the rows a mirror journals: known kinds viewed, unknown kinds as served.

    Parameters
    ----------
    events : Iterable[StoredEvent]
        Validated peer events as fetched, raw or already viewed.

    Returns
    -------
    list[StoredEvent]
        The public view of each event of a kind this Core knows, and each event
        of a kind it does not know unchanged, in the same order.
    """
    return [
        public_event_view(event, version=MIRROR_VIEW) if is_known_kind(event.kind) else event
        for event in events
    ]


def journalled_hub_events(events: Iterable[HubEvent]) -> tuple[HubEvent, ...]:
    """Return the anchors a checkpoint keeps: known kinds viewed, unknown kinds as served.

    Parameters
    ----------
    events : Iterable[HubEvent]
        Prior anchors and suffix events, raw or already viewed.

    Returns
    -------
    tuple[HubEvent, ...]
        The public view of each event of a kind this Core knows, and each event
        of a kind it does not know unchanged, in the same order.
    """
    return tuple(
        viewed_hub_event(event) if is_known_kind(event.kind) else event for event in events
    )
