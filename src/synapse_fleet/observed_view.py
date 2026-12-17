# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — observed fleet view from the local mirror
"""Render peers' coordination state from the daemon's mirror — offline.

The sync daemon already holds a durable copy of every peer's event log,
so the observed view (board, progress, claims) needs no network at all:
the mirror is replayed through the core's follower fold and rendered with
every foreign fact clearly marked ``observed@<hub>``. Observed state is
ADVISORY — it never grants a claim and never carries local authority;
the rendering repeats that on its face so an operator cannot mistake a
peer's claim for a local one.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from synapse_channel.federation_api.models import (
    StoredEvent,
)
from synapse_channel.federation_api.peers import (
    ObservedBoardConflict,
    ObservedBoardProvenance,
)

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_replay import JournalReplayFollower, JournalReplayPlan
from synapse_fleet.journal_snapshot import read_mirror_plan
from synapse_fleet.peer_journal import PeerJournal

ADVISORY_NOTICE = "observed views are advisory; they never grant claims or local authority"


@dataclass(frozen=True)
class ObservedTaskRow:
    """One task as observed across peer hubs.

    Attributes
    ----------
    task_id : str
        Task identifier.
    status : str
        Core-selected display status; unresolved divergence is carried
        separately and is not resolved by displaying this value.
    title : str
        Latest declared title, empty when never set.
    claimed_by : str | None, default=None
        Claimant of the latest observed claim, when one is live.
    claim_hub : str | None, default=None
        Hub the live claim was observed at (the ``observed@<hub>`` tag).
    board_provenance : ObservedBoardProvenance | None, default=None
        Core's display-winner evidence, not an authority grant. None for a
        claim-only row with no observed board declaration.
    board_conflict : ObservedBoardConflict | None, default=None
        Unresolved divergent board heads retained by Core, including their
        payload-free fingerprints. None means no conflict in this mirror,
        not proof that absent peers agree.
    """

    task_id: str
    status: str
    title: str
    claimed_by: str | None = None
    claim_hub: str | None = None
    board_provenance: ObservedBoardProvenance | None = None
    board_conflict: ObservedBoardConflict | None = None


@dataclass(frozen=True)
class PeerMirrorRow:
    """Mirror/sync summary of one peer.

    Attributes
    ----------
    peer_id : str
        Peer identifier.
    cursor : int
        Highest mirrored ``seq``.
    events : int
        Events held in the local mirror.
    last_success_at : float | None, default=None
        Last successful poll recorded in the daemon's status snapshot.
        None means no success time is available, not proof of no past sync.
    consecutive_failures : int | None, default=None
        Failure streak per the snapshot; None when the peer has no status.
        Zero is a recorded count, not a current health assertion.
    status_written_at : float | None, default=None
        Snapshot wall-clock time in UNIX seconds, or None without peer status.
        Rendering and checkpoint replay never refresh this observation time.
    caught_up : bool | None, default=None
        Whether the recorded drain reached a short page. False includes
        partial success and failure; None means no usable observation.
        True describes that drain, not the peer's current state.
    budget_exhausted_reason : str | None, default=None
        Recorded drain limit (pages, events, or wall_time), if any.
        None does not imply completion; consult caught_up separately.
    """

    peer_id: str
    cursor: int
    events: int
    last_success_at: float | None = None
    consecutive_failures: int | None = None
    status_written_at: float | None = None
    caught_up: bool | None = None
    budget_exhausted_reason: str | None = None


@dataclass(frozen=True)
class ObservedFleetView:
    """The rendered observed view of the whole mirrored fleet.

    Attributes
    ----------
    generated_at : float
        Wall-clock time of the rendering.
    peers : list[PeerMirrorRow], default=field(default_factory=list)
        Mirror summaries in peer order.
    tasks : list[ObservedTaskRow], default=field(default_factory=list)
        Observed board rows in task order.
    progress_notes : int, default=0
        Size of the merged grow-only progress ledger.
    writer_generation : tuple[int, int, str] | None, default=None
        The active writer's state-root device, inode and correlation marker,
        or ``None`` when no writer lease is held.
    """

    generated_at: float
    peers: list[PeerMirrorRow] = field(default_factory=list)
    tasks: list[ObservedTaskRow] = field(default_factory=list)
    progress_notes: int = 0
    writer_generation: tuple[int, int, str] | None = None

    def to_dict(self) -> dict[str, object]:
        """Return the JSON-shaped view (advisory notice included).

        Returns
        -------
        dict[str, object]
            Stable mapping for serialisation.
        """
        document: dict[str, object] = {
            "advisory": ADVISORY_NOTICE,
            "generated_at": self.generated_at,
            "peers": [
                {
                    "peer_id": p.peer_id,
                    "cursor": p.cursor,
                    "events": p.events,
                    "last_success_at": p.last_success_at,
                    "consecutive_failures": p.consecutive_failures,
                    "status_written_at": p.status_written_at,
                    "caught_up": p.caught_up,
                    "budget_exhausted_reason": p.budget_exhausted_reason,
                }
                for p in self.peers
            ],
            "tasks": [
                {
                    "task_id": t.task_id,
                    "status": t.status,
                    "title": t.title,
                    "claimed_by": t.claimed_by,
                    "claim_hub": t.claim_hub,
                    "board_provenance": (
                        None if t.board_provenance is None else t.board_provenance.to_dict()
                    ),
                    "board_conflict": (
                        None if t.board_conflict is None else t.board_conflict.to_dict()
                    ),
                }
                for t in self.tasks
            ],
            "progress_notes": self.progress_notes,
        }
        if self.writer_generation is not None:
            device, inode, marker = self.writer_generation
            document["writer_generation"] = {
                "version": 1,
                "device": device,
                "inode": inode,
                "marker": marker,
            }
        return document


async def build_observed_view(
    state_dir: str | Path,
    *,
    clock: Callable[[], float] = time.time,
) -> ObservedFleetView:
    """Fold the local mirror into the observed fleet view — no network.

    Parameters
    ----------
    state_dir : str | Path
        Sync-daemon state directory (mirror + status snapshot).
    clock : Callable[[], float], default=time.time
        Wall-clock source.

    Returns
    -------
    ObservedFleetView
        Peers' mirror summaries plus the observed board with every claim
        tagged by the hub it was observed at.

    Raises
    ------
    JournalIntegrityError
        If a mirrored journal is corrupt (fail-closed; restore the
        mirror rather than render half a view), or a peer holds an
        interrupted prune that only a leased recovery may complete.

    Notes
    -----
    The read takes no writer lease and changes nothing: a missing state
    directory is an empty view and is not created, and the status, the
    checkpoint and every journal come from one held state root.
    """
    snapshot = read_mirror_plan(state_dir)
    return await _fold_observed_view(
        snapshot.plan,
        snapshot.peers,
        snapshot.cursors.__getitem__,
        snapshot.status,
        generation=None,
        clock=clock,
    )


async def build_observed_view_from_journal(
    journal: PeerJournal,
    snapshot: dict[str, object] | None,
    *,
    clock: Callable[[], float] = time.time,
) -> ObservedFleetView:
    """Fold a caller-owned journal and its matching captured status snapshot."""
    generation = journal.writer_generation
    if generation is not None:
        expected = {
            "version": 1,
            "device": generation[0],
            "inode": generation[1],
            "marker": generation[2],
        }
        if snapshot is None or snapshot.get("writer_generation") != expected:
            raise JournalIntegrityError("observed view status does not match writer generation")
    plan = journal.replay_plan()
    return await _fold_observed_view(
        plan, journal.peers(), journal.cursor, snapshot, generation=generation, clock=clock
    )


async def _fold_observed_view(
    plan: JournalReplayPlan,
    peers: Sequence[str],
    cursor_of: Callable[[str], int],
    snapshot: dict[str, object] | None,
    *,
    generation: tuple[int, int, str] | None,
    clock: Callable[[], float],
) -> ObservedFleetView:
    """Fold one verified replay plan, its peers' cursors and a status snapshot into the view.

    ``generation`` is the writer lease's generation on the leased path and ``None``
    on the unleased read, which by contract exports no writer generation.
    """
    follower = JournalReplayFollower.from_checkpoint(plan.checkpoint)
    snapshot_peers: dict[str, dict[str, object]] = {}
    if snapshot is not None:
        raw_peers = snapshot.get("peers", [])
        entries = raw_peers if isinstance(raw_peers, list) else []
        for entry in entries:
            if isinstance(entry, dict) and isinstance(entry.get("peer_id"), str):
                snapshot_peers[str(entry["peer_id"])] = entry

    peer_rows: list[PeerMirrorRow] = []
    for peer_id in peers:
        events = plan.suffixes[peer_id]

        async def replay_fetch(
            after_seq: int, _events: tuple[StoredEvent, ...] = events
        ) -> tuple[StoredEvent, ...]:
            return tuple(event for event in _events if event.seq > after_seq)

        await follower.poll(peer_id, replay_fetch)
        checkpoint_peer = (
            plan.checkpoint.peers.get(peer_id) if plan.checkpoint is not None else None
        )
        event_count = (checkpoint_peer.event_count if checkpoint_peer is not None else 0) + len(
            events
        )
        state = snapshot_peers.get(peer_id, {})
        last_success = state.get("last_success_at")
        failures = state.get("consecutive_failures")
        caught_up = state.get("caught_up")
        exhausted_reason = state.get("budget_exhausted_reason")
        written_at = snapshot.get("written_at") if snapshot is not None and state else None
        peer_rows.append(
            PeerMirrorRow(
                peer_id=peer_id,
                cursor=cursor_of(peer_id),
                events=event_count,
                last_success_at=float(last_success)
                if isinstance(last_success, int | float)
                else None,
                consecutive_failures=int(failures) if isinstance(failures, int) else None,
                status_written_at=float(written_at)
                if isinstance(written_at, int | float)
                else None,
                caught_up=caught_up if isinstance(caught_up, bool) else None,
                budget_exhausted_reason=exhausted_reason
                if isinstance(exhausted_reason, str)
                else None,
            )
        )

    observed = follower.observed()
    task_rows: list[ObservedTaskRow] = []
    # Union of declared board tasks and observed claims: a lease-claim
    # (claim without a declared board task) must still surface — work
    # claims are exactly what a fleet operator watches for.
    for task_id in sorted(observed.board.keys() | observed.observed_claims.keys()):
        record = observed.board.get(task_id, {})
        claim = observed.observed_claims.get(task_id)
        claimed_by: str | None = None
        claim_hub: str | None = None
        status = str(record.get("status", "unknown"))
        if claim is not None:
            claim_body = dict(claim.claim)
            raw_claimant = claim_body.get("owner")
            claimed_by = str(raw_claimant) if raw_claimant is not None else "unknown"
            claim_hub = claim.hub_id
            if not record:
                # Claim-only row: the claim body carries the only status.
                status = str(claim_body.get("status", "claimed"))
        task_rows.append(
            ObservedTaskRow(
                task_id=task_id,
                status=status,
                title=str(record.get("title", "")),
                claimed_by=claimed_by,
                claim_hub=claim_hub,
                board_provenance=observed.board_provenance.get(task_id),
                board_conflict=observed.board_conflicts.get(task_id),
            )
        )

    return ObservedFleetView(
        generated_at=clock(),
        peers=peer_rows,
        tasks=task_rows,
        progress_notes=len(observed.progress),
        writer_generation=generation,
    )


def render_observed_view(view: ObservedFleetView) -> str:
    """Render the view for a terminal, advisory notice first.

    Parameters
    ----------
    view : ObservedFleetView
        View built by :func:`build_observed_view`.

    Returns
    -------
    str
        Human-readable multi-line rendering; every foreign claim carries
        its ``observed@<hub>`` tag.
    """
    lines = [f"# {ADVISORY_NOTICE}"]
    if not view.peers:
        lines.append("no mirrored peers (has the sync daemon run?)")
        return "\n".join(lines) + "\n"
    lines.append("peers:")
    for peer in view.peers:
        seen = "unknown" if peer.last_success_at is None else f"at {peer.last_success_at:.0f}"
        failures = (
            "unknown" if peer.consecutive_failures is None else str(peer.consecutive_failures)
        )
        snapshot = (
            "unknown" if peer.status_written_at is None else f"at {peer.status_written_at:.0f}"
        )
        caught_up = "unknown" if peer.caught_up is None else str(peer.caught_up).lower()
        budget = (
            ""
            if peer.budget_exhausted_reason is None
            else f" drain_budget={peer.budget_exhausted_reason}"
        )
        lines.append(
            f"  {peer.peer_id}: cursor={peer.cursor} events={peer.events}"
            f" last_sync={seen} failures={failures} status_snapshot={snapshot}"
            f" caught_up={caught_up}{budget}"
        )
    lines.append(f"tasks ({len(view.tasks)} observed, {view.progress_notes} progress notes):")
    for task in view.tasks:
        claim = (
            f" claimed_by={task.claimed_by} [observed@{task.claim_hub}]"
            if task.claimed_by is not None
            else ""
        )
        title = f" {task.title!r}" if task.title else ""
        origin = (
            f" [display@{task.board_provenance.hub_id}]"
            if task.board_provenance is not None
            else ""
        )
        conflict = ""
        if task.board_conflict is not None:
            hubs = ",".join(contender.hub_id for contender in task.board_conflict.contenders)
            conflict = f" [conflict: unresolved; hubs={hubs}]"
        lines.append(f"  {task.task_id}: {task.status}{title}{claim}{origin}{conflict}")
    return "\n".join(lines) + "\n"
