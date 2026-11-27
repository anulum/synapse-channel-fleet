# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — lease-free read-only snapshots of a state directory
"""Read a Fleet state directory without a writer lease and without changing it.

The unleased readers (the observed view, the mirrored-event feed, the incident
timeline and the doctor) must not create the state layout or repair it while
they read. Each snapshot here opens the state root once and reads the status,
the checkpoint, the cursors and the segments through that one held directory,
so a root replaced after the open is never followed. Nothing is created, no
directory is made, and an interrupted prune is reported, never completed: only
the leased sync daemon, or ``synapse-fleet journal verify``, recovers it.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from synapse_fleet.journal_atomic import open_owner_directory_nofollow
from synapse_fleet.journal_checkpoint_ops import make_replay_plan
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_directories import require_owner_subdirectory
from synapse_fleet.journal_inspection import inspect_peer_in_root, uninitialised_report
from synapse_fleet.journal_inventory import retained_peers_at
from synapse_fleet.journal_recovery import JournalReport
from synapse_fleet.journal_replay import JournalReplayPlan
from synapse_fleet.journal_retention import prune_pending_at
from synapse_fleet.journal_seal_recovery import seal_pending_at
from synapse_fleet.journal_segments import SegmentState, read_segment_state_at
from synapse_fleet.journal_storage import read_cursor_at
from synapse_fleet.peer_identity import validate_peer_id
from synapse_fleet.sync_status import read_status_at

__all__ = [
    "PRUNE_PENDING_STATUS",
    "SEAL_PENDING_STATUS",
    "MirrorPlanSnapshot",
    "MirrorReportSnapshot",
    "read_mirror_plan",
    "read_mirror_plan_at",
    "read_mirror_reports",
    "read_mirror_reports_at",
]

PRUNE_PENDING_STATUS = "prune_pending"
"""Report status of a peer whose interrupted prune awaits a leased recovery."""

SEAL_PENDING_STATUS = "seal_pending"
"""Report status of a peer whose interrupted seal or stale temp awaits a leased recovery."""

_RECOVERY = "the running sync daemon or `synapse-fleet journal verify` recovers it"


@dataclass(frozen=True, slots=True)
class MirrorPlanSnapshot:
    """A verified replay plan, its cursors and the status, from one held root.

    Attributes
    ----------
    plan : JournalReplayPlan
        The verified checkpoint and each peer's events after it.
    cursors : Mapping[str, int]
        The durable cursor of every retained peer.
    status : dict[str, object] | None
        The daemon status snapshot, or ``None`` before the daemon wrote one.
    root_identity : tuple[int, int] | None
        ``(st_dev, st_ino)`` of the held root, or ``None`` when it is missing.
    """

    plan: JournalReplayPlan
    cursors: Mapping[str, int]
    status: dict[str, object] | None
    root_identity: tuple[int, int] | None

    @property
    def peers(self) -> tuple[str, ...]:
        """Return the retained peers, sorted.

        Returns
        -------
        tuple[str, ...]
            Every peer with durable mirror state.
        """
        return tuple(sorted(self.cursors))


@dataclass(frozen=True, slots=True)
class MirrorReportSnapshot:
    """Per-peer journal reports and the status, from one held root.

    Attributes
    ----------
    reports : Mapping[str, JournalReport] | None
        One report per requested peer, or ``None`` when the retained mirror
        inventory or a peer's layout cannot be read. The status is still read.
    status : dict[str, object] | None
        The daemon status snapshot, or ``None`` before the daemon wrote one.
    root_identity : tuple[int, int] | None
        ``(st_dev, st_ino)`` of the held root, or ``None`` when it is missing.
    """

    reports: Mapping[str, JournalReport] | None
    status: dict[str, object] | None
    root_identity: tuple[int, int] | None


class _HeldRootJournal:
    """The reads replay planning makes, over one held root, with no recovery or write."""

    def __init__(self, root_descriptor: int) -> None:
        self._root = root_descriptor

    @contextmanager
    def checkpoint_root(self) -> Iterator[int]:
        """Yield the held root after refusing any peer with an interrupted prune or seal."""
        peers = self.peers_at(self._root)
        pending = [peer for peer in peers if prune_pending_at(self._root, peer)]
        if pending:
            raise JournalIntegrityError(
                "an interrupted prune awaits recovery for " + ", ".join(pending) + f"; {_RECOVERY}"
            )
        seal_pending = [peer for peer in peers if seal_pending_at(self._root, peer)]
        if seal_pending:
            raise JournalIntegrityError(
                "an interrupted seal awaits recovery for "
                + ", ".join(seal_pending)
                + f"; {_RECOVERY}"
            )
        yield self._root

    def peers_at(self, state_descriptor: int) -> list[str]:
        """Return the retained peers beneath the held root."""
        return _retained_peers(state_descriptor)

    def segment_state_at(self, state_descriptor: int, peer_id: str) -> SegmentState:
        """Return one peer's strictly verified segment state."""
        return read_segment_state_at(state_descriptor, peer_id)

    def cursor_at(self, state_descriptor: int, peer_id: str) -> int:
        """Return one peer's durable cursor."""
        cursor_descriptor = require_owner_subdirectory(
            state_descriptor, "cursor", label="peer-cursor directory"
        )
        try:
            return read_cursor_at(cursor_descriptor, f"{peer_id}.cursor", peer_id)
        finally:
            os.close(cursor_descriptor)


def _retained_peers(root_descriptor: int) -> list[str]:
    """Return the retained peers, turning an invalid retained name into an integrity error."""
    try:
        return retained_peers_at(root_descriptor)
    except ValueError:
        raise JournalIntegrityError("retained peer inventory has an invalid identifier") from None


def _root_identity(root_descriptor: int) -> tuple[int, int]:
    """Return ``(st_dev, st_ino)`` of the held state root."""
    held = os.fstat(root_descriptor)
    return held.st_dev, held.st_ino


def _open_root(state_dir: str | Path) -> int | None:
    """Open the state root once, no-follow and owner-only, or return ``None`` when missing."""
    return open_owner_directory_nofollow(
        Path(state_dir), label="Fleet state directory", missing_ok=True
    )


def _requested(peer_ids: Sequence[str]) -> tuple[str, ...]:
    """Validate a peer request and drop duplicates, keeping the first order."""
    if isinstance(peer_ids, str):
        raise ValueError("peer_ids must be a sequence of peer identifiers, not one string")
    requested = tuple(dict.fromkeys(peer_ids))
    for peer_id in requested:
        validate_peer_id(peer_id)
    return requested


def read_mirror_plan_at(root_descriptor: int) -> MirrorPlanSnapshot:
    """Return the verified replay plan, cursors and status beneath a held state root.

    Parameters
    ----------
    root_descriptor : int
        Caller-owned descriptor of the validated state root. Every read goes
        through it, so a root replaced at the path after the open is not followed.

    Returns
    -------
    MirrorPlanSnapshot
        The checkpoint and suffixes ``replay_plan`` returns, read without a
        lease, plus every retained cursor and the status from the same root.

    Raises
    ------
    JournalIntegrityError
        If a journal, a cursor, the status or the checkpoint fails
        verification, or a peer holds an interrupted prune that only a leased
        recovery may complete.
    """
    status = read_status_at(root_descriptor)
    journal = _HeldRootJournal(root_descriptor)
    plan = make_replay_plan(journal)
    cursors = {peer: journal.cursor_at(root_descriptor, peer) for peer in plan.suffixes}
    return MirrorPlanSnapshot(
        plan, MappingProxyType(cursors), status, _root_identity(root_descriptor)
    )


def read_mirror_plan(state_dir: str | Path) -> MirrorPlanSnapshot:
    """Return the verified replay plan, cursors and status of a state directory.

    Parameters
    ----------
    state_dir : str | Path
        Sync-daemon state directory. A missing directory is an empty mirror and
        is not created.

    Returns
    -------
    MirrorPlanSnapshot
        See :func:`read_mirror_plan_at`; an empty snapshot for a missing root.

    Raises
    ------
    JournalIntegrityError
        If root custody fails, or as :func:`read_mirror_plan_at` raises.
    """
    root = _open_root(state_dir)
    if root is None:
        return MirrorPlanSnapshot(
            JournalReplayPlan(checkpoint=None, suffixes=MappingProxyType({})),
            MappingProxyType({}),
            None,
            None,
        )
    try:
        return read_mirror_plan_at(root)
    finally:
        os.close(root)


def read_mirror_reports_at(root_descriptor: int, peer_ids: Sequence[str]) -> MirrorReportSnapshot:
    """Return one journal report per requested peer and the status, beneath a held root.

    Parameters
    ----------
    root_descriptor : int
        Caller-owned descriptor of the validated state root.
    peer_ids : Sequence[str]
        Peers to report on. Duplicates share one report.

    Returns
    -------
    MirrorReportSnapshot
        A report per peer: an uninitialised report when nothing is retained, a
        ``prune_pending`` report for a peer whose interrupted prune awaits a
        leased recovery, and otherwise the strict cursor and integrity report.
        ``reports`` is ``None`` when the retained inventory or a peer layout
        cannot be read; the status is still returned.

    Raises
    ------
    JournalIntegrityError
        If the status is invalid.
    ValueError
        If a peer identifier is invalid or the request is one string.
    """
    requested = _requested(peer_ids)
    status = read_status_at(root_descriptor)
    identity = _root_identity(root_descriptor)
    try:
        reports = _reports_at(root_descriptor, requested)
    except JournalIntegrityError:
        return MirrorReportSnapshot(None, status, identity)
    return MirrorReportSnapshot(MappingProxyType(reports), status, identity)


def read_mirror_reports(state_dir: str | Path, peer_ids: Sequence[str]) -> MirrorReportSnapshot:
    """Return one journal report per requested peer and the status of a state directory.

    Parameters
    ----------
    state_dir : str | Path
        Sync-daemon state directory. A missing directory is an empty mirror and
        is not created.
    peer_ids : Sequence[str]
        Peers to report on. Duplicates share one report.

    Returns
    -------
    MirrorReportSnapshot
        See :func:`read_mirror_reports_at`; uninitialised reports for a missing root.

    Raises
    ------
    JournalIntegrityError
        If root custody fails, or as :func:`read_mirror_reports_at` raises.
    ValueError
        If a peer identifier is invalid or the request is one string.
    """
    requested = _requested(peer_ids)
    root = _open_root(state_dir)
    if root is None:
        empty = {peer_id: uninitialised_report(peer_id) for peer_id in requested}
        return MirrorReportSnapshot(MappingProxyType(empty), None, None)
    try:
        return read_mirror_reports_at(root, requested)
    finally:
        os.close(root)


def _readable_prune_pending(root: int, peer_id: str) -> bool:
    """Return whether one peer holds a readable interrupted prune.

    An unreadable prune intent returns ``False`` so the strict inspection, which
    refuses any prune intent it cannot verify, reports that peer unhealthy.
    """
    try:
        return prune_pending_at(root, peer_id)
    except JournalIntegrityError:
        return False


def _readable_seal_pending(root: int, peer_id: str) -> bool:
    """Return whether one peer holds a readable interrupted seal or valid atomic temp."""
    try:
        return seal_pending_at(root, peer_id)
    except JournalIntegrityError:
        return False


def _reports_at(root: int, requested: Iterable[str]) -> dict[str, JournalReport]:
    """Report every requested peer beneath the held root, changing nothing.

    A peer whose prune or seal intent cannot be read (a torn plan, a quarantine
    that is not a directory, or a malformed temp file) is that peer's own
    integrity failure: the strict inspection reports it unhealthy, and every
    other peer is still reported on its own state.
    """
    retained = _retained_peers(root)
    reports: dict[str, JournalReport] = {}
    for peer_id in requested:
        if not retained:
            reports[peer_id] = uninitialised_report(peer_id)
        elif _readable_prune_pending(root, peer_id):
            reports[peer_id] = JournalReport(
                peer_id=peer_id,
                status=PRUNE_PENDING_STATUS,
                cursor=None,
                tail=None,
                event_count=None,
                repairable=False,
                detail=f"an interrupted prune awaits recovery; {_RECOVERY}",
            )
        elif _readable_seal_pending(root, peer_id):
            reports[peer_id] = JournalReport(
                peer_id=peer_id,
                status=SEAL_PENDING_STATUS,
                cursor=None,
                tail=None,
                event_count=None,
                repairable=False,
                detail=f"an interrupted seal awaits recovery; {_RECOVERY}",
            )
        else:
            reports[peer_id] = inspect_peer_in_root(root, peer_id, None)[0]
    return reports
