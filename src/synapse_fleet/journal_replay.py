# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — checkpoint-seeded observed-state follower
"""Fold checkpoint anchors plus verified suffixes through Core's public semantics."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from synapse_channel.core.multihub_fold import ObservedState, fold_observed_state
from synapse_channel.core.multihub_follower import EventFetcher
from synapse_channel.core.multihub_merge import HubEvent, merge_event_logs, tag_events
from synapse_channel.core.persistence import StoredEvent

from synapse_fleet.journal_checkpoint import JournalCheckpoint
from synapse_fleet.journal_codec import JournalIntegrityError


@dataclass(frozen=True)
class JournalReplayPlan:
    """Verified checkpoint and per-peer raw suffixes needed at startup.

    Parameters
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

    Parameters
    ----------
    cursors : Mapping[str, int]
        Verified per-peer checkpoint cursors.
    anchors : Iterable[HubEvent]
        Minimal order-preserving checkpoint fold basis.

    Raises
    ------
    JournalIntegrityError
        If cursors are invalid, anchors duplicate/reorder, or an anchor exceeds
        its peer cursor.
    """

    def __init__(
        self,
        cursors: Mapping[str, int] | None = None,
        anchors: Iterable[HubEvent] = (),
    ) -> None:
        """Validate and retain one replay seed without filesystem access."""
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
        supplied = tuple(anchors)
        if supplied != tuple(merge_event_logs(supplied)):
            raise JournalIntegrityError("journal replay anchors duplicate or reorder")
        for event in supplied:
            if event.hub_id not in raw_cursors or event.seq > raw_cursors[event.hub_id]:
                raise JournalIntegrityError("journal replay anchor exceeds its peer cursor")
        self._events = {event.identity: event for event in supplied}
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
        """Fetch and fold one peer suffix past its seeded cursor.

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
        """
        fetched = await fetch(self._cursors.get(peer_id, 0))
        for event in tag_events(peer_id, fetched):
            self._events.setdefault(event.identity, event)
            self._cursors[peer_id] = max(self._cursors.get(peer_id, 0), event.seq)
        self._cursors.setdefault(peer_id, 0)
        return self.observed()

    def observed(self) -> ObservedState:
        """Return Core's deterministic fold over the current replay union."""
        return fold_observed_state(merge_event_logs(self._events.values()))

    def cursor(self, peer_id: str) -> int:
        """Return the highest seeded or consumed sequence for one peer."""
        return self._cursors.get(peer_id, 0)

    def peers(self) -> tuple[str, ...]:
        """Return every seeded or consumed peer identifier in sort order."""
        return tuple(sorted(self._cursors))
