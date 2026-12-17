# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — bounded peer-journal integrity reports
"""Represent journal verification and narrowly permitted cursor recovery."""

from __future__ import annotations

from dataclasses import dataclass, replace

from synapse_fleet.journal_checkpoint import CheckpointPeer
from synapse_fleet.journal_segments import SegmentState


@dataclass(frozen=True)
class JournalReport:
    """One peer mirror's verified recovery state.

    Attributes
    ----------
    peer_id : str
        Peer journal key.
    status : str
        Healthy, cursor-ahead, cursor-behind, or corrupt status.
    cursor : int | None
        Persisted cursor when readable.
    tail : int | None
        Last strictly decoded journal sequence when readable.
    event_count : int | None
        Number of strictly decoded events when readable.
    repairable : bool
        Whether cursor-back-to-tail repair is permitted.
    detail : str
        Bounded operator-facing explanation.
    sealed_segment_count : int | None, default=None
        Retained immutable segment count when storage decoded.
    retained_bytes : int | None, default=None
        Per-peer manifest, segment, and active-suffix bytes when decoded.
    oldest_segment_at : float | None, default=None
        Timestamp of the first event in the oldest retained sealed segment.
    base_last_seq : int | None, default=None
        Highest raw sequence compacted into the checkpoint-proven base.
    checkpoint_cursor : int | None, default=None
        Current checkpoint cursor for this peer.
    replay_suffix_events : int | None, default=None
        Retained raw events startup must replay past the checkpoint.
    prunable_segments : int | None, default=None
        Retained segments covered by the current checkpoint.
    """

    peer_id: str
    status: str
    cursor: int | None
    tail: int | None
    event_count: int | None
    repairable: bool
    detail: str
    sealed_segment_count: int | None = None
    retained_bytes: int | None = None
    oldest_segment_at: float | None = None
    base_last_seq: int | None = None
    checkpoint_cursor: int | None = None
    replay_suffix_events: int | None = None
    prunable_segments: int | None = None

    @property
    def healthy(self) -> bool:
        """Return whether journal and cursor agree exactly.

        Returns
        -------
        bool
            True only for status healthy.
        """
        return self.status == "healthy"

    def to_dict(self) -> dict[str, object]:
        """Return a stable JSON-shaped operator report.

        Returns
        -------
        dict[str, object]
            All report fields plus the derived healthy flag.
        """
        return {
            "peer_id": self.peer_id,
            "status": self.status,
            "cursor": self.cursor,
            "tail": self.tail,
            "event_count": self.event_count,
            "healthy": self.healthy,
            "repairable": self.repairable,
            "detail": self.detail,
            "sealed_segment_count": self.sealed_segment_count,
            "retained_bytes": self.retained_bytes,
            "oldest_segment_at": self.oldest_segment_at,
            "base_last_seq": self.base_last_seq,
            "checkpoint_cursor": self.checkpoint_cursor,
            "replay_suffix_events": self.replay_suffix_events,
            "prunable_segments": self.prunable_segments,
        }

    def render(self) -> str:
        """Render one concise operator line.

        Returns
        -------
        str
            Human-readable status with cursor, tail, and detail.
        """
        cursor = "unknown" if self.cursor is None else str(self.cursor)
        tail = "unknown" if self.tail is None else str(self.tail)
        retained_bytes = "unknown" if self.retained_bytes is None else str(self.retained_bytes)
        segments = (
            "unknown" if self.sealed_segment_count is None else str(self.sealed_segment_count)
        )
        oldest = "none" if self.oldest_segment_at is None else f"{self.oldest_segment_at:.6f}"
        return (
            f"{self.peer_id}: {self.status} cursor={cursor} tail={tail} "
            f"bytes={retained_bytes} sealed_segments={segments} oldest_segment_at={oldest} "
            f"repairable={str(self.repairable).lower()} — {self.detail}"
        )


def enrich_journal_report(
    report: JournalReport,
    state: SegmentState,
    proof: CheckpointPeer | None,
) -> JournalReport:
    """Attach verified disk, age, checkpoint, and replay telemetry.

    Parameters
    ----------
    report : JournalReport
        Health result for the same strictly decoded state.
    state : SegmentState
        Verified manifest, segments, and active suffix.
    proof : CheckpointPeer | None
        Current verified checkpoint proof for the peer, when one exists.

    Returns
    -------
    JournalReport
        Immutable report carrying telemetry derived only from verified data.
    """
    if proof is None:
        checkpoint_cursor = None
        replay_suffix_events = len(state.events)
        prunable_segments = 0
    else:
        checkpoint_cursor = proof.cursor
        replay_suffix_events = sum(event.seq > proof.cursor for event in state.events)
        _target, removed = state.manifest.prune_through(proof.sealed_chain_sha256)
        prunable_segments = len(removed)
    oldest_segment_at = state.sealed_events[0].ts if state.sealed_events else None
    return replace(
        report,
        sealed_segment_count=len(state.manifest.segments),
        retained_bytes=state.retained_bytes,
        oldest_segment_at=oldest_segment_at,
        base_last_seq=state.manifest.base_last_seq,
        checkpoint_cursor=checkpoint_cursor,
        replay_suffix_events=replay_suffix_events,
        prunable_segments=prunable_segments,
    )
