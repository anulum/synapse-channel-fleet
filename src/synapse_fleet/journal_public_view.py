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

A kind this Core does not know is journalled and anchored exactly as served,
and only read through the view. Only a newer owner can send such a kind, and a
newer owner has already applied its own view, so nothing private is kept; a
Fleet that later learns the kind can then read what that owner served. This
rests on Core never removing an event kind: an owner that predates the view
can only emit kinds this Core knows, so each of its rows is journalled viewed.
"""

from __future__ import annotations

from collections.abc import Iterable

from synapse_channel.federation_api import (
    HubEvent,
    StoredEvent,
    public_event_view,
)

from synapse_fleet.journal_codec import is_known_kind

MIRROR_VIEW: str = "public-v2"
"""The view a Fleet mirror holds and commits: Core's public multi-hub view, version 2.

Core keeps every released view available, frozen, by version. A mirror's journal, its
checkpoints and the Merkle roots in its receipts were made under this view, so Fleet names
it explicitly instead of following Core's newest view: a newer view applied to an older
mirror would change what the mirror commits. Moving to a newer view is its own change, with
its receipt rules.
"""


def viewed_events(events: Iterable[StoredEvent]) -> list[StoredEvent]:
    """Return the public view of each stored event, in the same order.

    Parameters
    ----------
    events : Iterable[StoredEvent]
        Peer events as fetched or as stored, raw or already viewed.

    Returns
    -------
    list[StoredEvent]
        One viewed event per input event; an event the view leaves unchanged is
        returned as the same object.
    """
    return [public_event_view(event, version=MIRROR_VIEW) for event in events]


def viewed_hub_event(event: HubEvent) -> HubEvent:
    """Return the public view of one hub-tagged event.

    Parameters
    ----------
    event : HubEvent
        A tagged peer event, raw or already viewed.

    Returns
    -------
    HubEvent
        ``event`` itself when the view leaves it unchanged, otherwise the same
        identity, time and kind with the viewed payload.
    """
    stored = StoredEvent(seq=event.seq, ts=event.ts, kind=event.kind, payload=dict(event.payload))
    viewed = public_event_view(stored, version=MIRROR_VIEW)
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
