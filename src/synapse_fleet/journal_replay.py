# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — checkpoint-seeded observed-state follower
"""Fold checkpoint anchors plus verified suffixes through Core's public semantics."""

from __future__ import annotations

import hashlib
import math
import struct
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from synapse_channel.federation_api.models import (
    HubEvent,
    StoredEvent,
)
from synapse_channel.federation_api.peers import (
    EventFetcher,
    ObservedState,
    fold_observed_state,
    merge_event_logs,
    tag_events,
)

from synapse_fleet.finite_numbers import finite_float
from synapse_fleet.journal_checkpoint import JournalCheckpoint
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_public_view import (
    pair_view,
    viewed_events,
    viewed_hub_event,
    viewed_hub_events,
)

_FINGERPRINT_DOMAIN = b"synapse-channel:multihub-event-fingerprint:v1\x00"
_MAX_PAYLOAD_DEPTH = 64


def _frame(tag: bytes, payload: bytes) -> bytes:
    """Return one unambiguous type-tagged, length-prefixed byte segment."""
    return tag + len(payload).to_bytes(8, "big") + payload


def _encode_value(value: object, *, depth: int, active: set[int]) -> bytes:
    """Encode one finite JSON-shaped payload value without type ambiguity."""
    if depth > _MAX_PAYLOAD_DEPTH:
        raise JournalIntegrityError("multi-hub event payload exceeds supported nesting depth")
    if value is None:
        return b"n"
    if value is True:
        return b"b1"
    if value is False:
        return b"b0"
    if isinstance(value, int):
        return _frame(b"i", str(value).encode("ascii"))
    if isinstance(value, float):
        if not math.isfinite(value):
            raise JournalIntegrityError("multi-hub event payload floats must be finite")
        return _frame(b"f", struct.pack(">d", value))
    if isinstance(value, str):
        try:
            encoded_str = value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise JournalIntegrityError("multi-hub event payload must be valid UTF-8") from exc
        return _frame(b"s", encoded_str)
    if isinstance(value, list):
        marker = id(value)
        if marker in active:
            raise JournalIntegrityError("multi-hub event payload contains a reference cycle")
        active.add(marker)
        try:
            body = b"".join(
                _frame(b"v", _encode_value(item, depth=depth + 1, active=active)) for item in value
            )
        finally:
            active.remove(marker)
        return _frame(b"l", body)
    if isinstance(value, Mapping):
        marker = id(value)
        if marker in active:
            raise JournalIntegrityError("multi-hub event payload contains a reference cycle")
        active.add(marker)
        try:
            members: list[tuple[bytes, object]] = []
            for key, item in value.items():
                if not isinstance(key, str):
                    raise JournalIntegrityError("multi-hub event payload keys must be strings")
                try:
                    encoded_key = key.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise JournalIntegrityError(
                        "multi-hub event payload keys must be valid UTF-8"
                    ) from exc
                members.append((encoded_key, item))
            members.sort(key=lambda member: member[0])
            body = b"".join(
                _frame(b"k", encoded_key)
                + _frame(b"v", _encode_value(item, depth=depth + 1, active=active))
                for encoded_key, item in members
            )
        finally:
            active.remove(marker)
        return _frame(b"o", body)
    raise JournalIntegrityError(f"unsupported multi-hub event payload type: {type(value).__name__}")


def event_fingerprint(event: HubEvent) -> str:
    """Return the domain-separated SHA-256 content fingerprint of one event.

    Parameters
    ----------
    event : HubEvent
        Tagged peer event whose identity and full content are committed.

    Returns
    -------
    str
        Lowercase 64-character SHA-256 hex digest matching Core's type-tagged,
        length-framed commitment over ``hub_id``, ``seq``, exact IEEE-754
        ``ts``, ``kind``, and recursively encoded ``payload``.

    Raises
    ------
    JournalIntegrityError
        If any event field is malformed, non-finite, cyclic, or non-JSON.
    """
    if not isinstance(event.hub_id, str) or not event.hub_id:
        raise JournalIntegrityError("multi-hub event hub_id must be a non-empty string")
    if isinstance(event.seq, bool) or not isinstance(event.seq, int) or event.seq < 1:
        raise JournalIntegrityError("multi-hub event sequence must be a positive integer")
    if isinstance(event.ts, bool) or not isinstance(event.ts, (int, float)):
        raise JournalIntegrityError("multi-hub event timestamp must be numeric")
    timestamp = finite_float(event.ts)
    if timestamp is None:
        raise JournalIntegrityError("multi-hub event timestamp must be finite")
    if not isinstance(event.kind, str) or not event.kind:
        raise JournalIntegrityError("multi-hub event kind must be a non-empty string")
    if not isinstance(event.payload, Mapping):
        raise JournalIntegrityError("multi-hub event payload must be a mapping")
    try:
        hub_bytes = event.hub_id.encode("utf-8")
        kind_bytes = event.kind.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise JournalIntegrityError("multi-hub event identity must be valid UTF-8") from exc

    digest = hashlib.sha256()
    digest.update(_FINGERPRINT_DOMAIN)
    digest.update(_frame(b"h", hub_bytes))
    digest.update(_frame(b"q", str(event.seq).encode("ascii")))
    digest.update(_frame(b"t", struct.pack(">d", timestamp)))
    digest.update(_frame(b"k", kind_bytes))
    digest.update(_frame(b"p", _encode_value(event.payload, depth=0, active=set())))
    return digest.hexdigest()


def _same_under_pair_view(accepted: HubEvent, offered: HubEvent) -> bool:
    """Return whether two copies of one row agree under their pair view.

    A row accepted without the dead-letter flag and the same row re-served with it, or
    the reverse, differ under the mirror view but are the same row; a real change in
    any field the pair view keeps still differs.

    Parameters
    ----------
    accepted : HubEvent
        The copy already accepted for this identity.
    offered : HubEvent
        The copy a peer presents again.

    Returns
    -------
    bool
        ``True`` when both copies have the same fingerprint under their pair view.
    """
    view = pair_view(accepted, offered)
    return event_fingerprint(viewed_hub_event(accepted, view=view)) == event_fingerprint(
        viewed_hub_event(offered, view=view)
    )


@dataclass(frozen=True)
class JournalReplayPlan:
    """Verified checkpoint and per-peer raw suffixes needed at startup.

    Attributes
    ----------
    checkpoint : JournalCheckpoint | None
        Self-verifying fold basis, absent before first checkpoint.
    suffixes : Mapping[str, tuple[StoredEvent, ...]]
        Strict retained events after each checkpoint cursor.
    """

    checkpoint: JournalCheckpoint | None
    suffixes: Mapping[str, tuple[StoredEvent, ...]]


class JournalReplayFollower:
    """Core-compatible follower seeded by checkpoint cursors and anchor events.

    As Core's own follower does, it fingerprints and folds only the public view
    of every event, its anchors included. A raw row from an owner that predates
    the view and the viewed row a newer owner serves for it are the same event
    here, so an owner's upgrade raises no false equivocation. Construction
    validates and retains one replay seed without filesystem access.

    Parameters
    ----------
    cursors : Mapping[str, int] | None, default=None
        Verified per-peer checkpoint cursors.
    anchors : Iterable[HubEvent], default=()
        Minimal order-preserving checkpoint fold basis.

    Raises
    ------
    JournalIntegrityError
        If cursors are invalid, anchors duplicate/reorder, an anchor exceeds
        its peer cursor, or any anchor fails content-bound fingerprinting.
    """

    def __init__(
        self,
        cursors: Mapping[str, int] | None = None,
        anchors: Iterable[HubEvent] = (),
    ) -> None:
        raw_cursors = dict(cursors or {})
        if any(
            not isinstance(peer_id, str)
            or not peer_id
            or isinstance(cursor, bool)
            or not isinstance(cursor, int)
            or cursor < 0
            for peer_id, cursor in raw_cursors.items()
        ):
            raise JournalIntegrityError("journal replay cursors are invalid")
        supplied = viewed_hub_events(anchors)
        if supplied != tuple(merge_event_logs(supplied)):
            raise JournalIntegrityError("journal replay anchors duplicate or reorder")
        fingerprints: dict[tuple[str, int], str] = {}
        for event in supplied:
            if event.hub_id not in raw_cursors or event.seq > raw_cursors[event.hub_id]:
                raise JournalIntegrityError("journal replay anchor exceeds its peer cursor")
            fingerprints[event.identity] = event_fingerprint(event)
        self._events = {event.identity: event for event in supplied}
        self._fingerprints = fingerprints
        self._cursors = raw_cursors

    @classmethod
    def from_checkpoint(cls, checkpoint: JournalCheckpoint | None) -> JournalReplayFollower:
        """Build an empty or checkpoint-seeded follower.

        Parameters
        ----------
        checkpoint : JournalCheckpoint | None
            Verified checkpoint, or ``None`` before first creation.

        Returns
        -------
        JournalReplayFollower
            Seeded follower ready for retained suffix polling.
        """
        if checkpoint is None:
            return cls()
        return cls(
            cursors={peer_id: peer.cursor for peer_id, peer in checkpoint.peers.items()},
            anchors=checkpoint.anchors,
        )

    async def poll(self, peer_id: str, fetch: EventFetcher) -> ObservedState:
        """Fetch, content-validate, and fold one peer suffix past its cursor.

        Every fetched event is viewed first. Exact duplicates of already-retained
        events, compared as views, remain idempotent. Any conflicting viewed
        content for a retained ``(peer_id, seq)`` identity raises
        :class:`JournalIntegrityError` without mutating follower state, as do
        unseen sequences at or below the peer's cursor or non-monotonic batches.

        Parameters
        ----------
        peer_id : str
            Peer whose suffix is being replayed or fetched.
        fetch : EventFetcher
            Returns events after the requested cursor.

        Returns
        -------
        ObservedState
            Core's exact fold over checkpoint anchors plus every suffix seen.

        Raises
        ------
        JournalIntegrityError
            If ``peer_id`` is empty, any fetched event fails content-bound
            validation, an identity equivocates, or an unseen sequence appears
            at or below the peer's cursor or out of order.
        """
        if not isinstance(peer_id, str) or not peer_id:
            raise JournalIntegrityError("journal replay peer id must be a non-empty string")
        fetched = await fetch(self._cursors.get(peer_id, 0))
        candidate_events = dict(self._events)
        candidate_fingerprints = dict(self._fingerprints)
        high_water = self._cursors.get(peer_id, 0)

        for event in tag_events(peer_id, viewed_events(fetched)):
            digest = event_fingerprint(event)
            identity = event.identity
            if event.seq <= high_water:
                accepted = candidate_fingerprints.get(identity)
                if accepted is None:
                    raise JournalIntegrityError(
                        f"peer {peer_id!r} presented unseen historical sequence {event.seq} "
                        f"at or below cursor {high_water}"
                    )
                prior = candidate_events.get(identity)
                if accepted != digest and (
                    prior is None or not _same_under_pair_view(prior, event)
                ):
                    raise JournalIntegrityError(
                        f"peer {peer_id!r} equivocated at sequence {event.seq}: "
                        f"accepted {accepted[:16]}, conflicting {digest[:16]}"
                    )
                continue
            candidate_events[identity] = event
            candidate_fingerprints[identity] = digest
            high_water = event.seq

        observed = fold_observed_state(merge_event_logs(candidate_events.values()))
        self._events = candidate_events
        self._fingerprints = candidate_fingerprints
        self._cursors[peer_id] = high_water
        return observed

    def events_after(self, peer_id: str, after_seq: int) -> tuple[HubEvent, ...]:
        """Return retained events for ``peer_id`` strictly after ``after_seq``."""
        matching = [
            event
            for (hub_id, seq), event in self._events.items()
            if hub_id == peer_id and seq > after_seq
        ]
        matching.sort(key=lambda event: event.seq)
        return tuple(matching)

    def observed(self) -> ObservedState:
        """Return Core's deterministic fold over the current replay union."""
        return fold_observed_state(merge_event_logs(self._events.values()))

    def cursor(self, peer_id: str) -> int:
        """Return the highest seeded or consumed sequence for one peer."""
        return self._cursors.get(peer_id, 0)

    def peers(self) -> tuple[str, ...]:
        """Return every seeded or consumed peer identifier in sort order."""
        return tuple(sorted(self._cursors))
