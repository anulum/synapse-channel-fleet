# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — crash-consistent per-peer event mirror
"""Coordinate strict journal decoding, durable writes, locking, and repair."""

from __future__ import annotations

import os
import re
import time
from collections.abc import Callable
from pathlib import Path

from synapse_channel.core.persistence import StoredEvent

from synapse_fleet.journal_atomic import (
    ensure_owner_directory,
    open_owner_directory_nofollow,
    open_owner_subdirectory_nofollow,
)
from synapse_fleet.journal_checkpoint import JournalCheckpoint
from synapse_fleet.journal_checkpoint_ops import (
    make_replay_plan,
    persist_checkpoint,
    verify_checkpoint,
)
from synapse_fleet.journal_codec import (
    JournalIntegrityError,
    encode_event_batch,
)
from synapse_fleet.journal_lock import JournalLockError, StateDirectoryLock
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_recovery import JournalReport, enrich_journal_report
from synapse_fleet.journal_replay import JournalReplayPlan
from synapse_fleet.journal_retention import recover_prune
from synapse_fleet.journal_segments import (
    SegmentState,
    read_segment_state_at,
    seal_active_segment,
    seal_active_segment_at,
)
from synapse_fleet.journal_storage import (
    append_journal_at,
    cursor_exists_at,
    read_cursor_at,
    replace_cursor,
    replace_cursor_at,
)

_PEER_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

__all__ = [
    "JournalIntegrityError",
    "JournalLockError",
    "JournalReport",
    "PeerJournal",
]


def _validate_peer_id(peer_id: str) -> None:
    """Require a filesystem-safe peer identifier.

    Parameters
    ----------
    peer_id : str
        Candidate peer id used in file names.

    Raises
    ------
    ValueError
        If the id is empty, starts with punctuation, exceeds 128 characters,
        or contains characters outside the safe set.
    """
    if not _PEER_ID_PATTERN.fullmatch(peer_id):
        raise ValueError(
            f"peer_id must match [A-Za-z0-9][A-Za-z0-9._-]* (max 128), got {peer_id!r}"
        )


class PeerJournal:
    """Filesystem-backed mirror of peer event logs.

    Parameters
    ----------
    state_dir : str | Path
        Daemon state directory. Journal and cursor subdirectories are created
        beneath it.

    Raises
    ------
    JournalIntegrityError
        If the state layout cannot be created.
    """

    def __init__(
        self,
        state_dir: str | Path,
        *,
        policy: JournalPolicy | None = None,
        create: bool = True,
    ) -> None:
        """Create the journal layout under the retained state directory.

        Parameters
        ----------
        state_dir : str | Path
            Daemon state directory.

        Raises
        ------
        JournalIntegrityError
            If required directories cannot be created.
        """
        self._root = Path(state_dir)
        self._journal_dir = self._root / "journal"
        self._segment_root = self._journal_dir / "segments"
        self._cursor_dir = self._root / "cursor"
        self._policy = policy or JournalPolicy()
        if not create:
            return
        try:
            ensure_owner_directory(self._root, label="Fleet state directory")
            ensure_owner_directory(self._journal_dir, label="peer-journal directory")
            ensure_owner_directory(self._cursor_dir, label="peer-cursor directory")
            ensure_owner_directory(self._segment_root, label="journal segment root")
        except JournalIntegrityError as exc:
            raise JournalIntegrityError(f"cannot create peer-journal layout: {exc}") from exc

    @property
    def state_dir(self) -> Path:
        """Return the retained state directory.

        Returns
        -------
        Path
            Root containing journals, cursors, and the writer lock.
        """
        return self._root

    def _journal_path(self, peer_id: str) -> Path:
        _validate_peer_id(peer_id)
        return self._journal_dir / f"{peer_id}.jsonl"

    def _cursor_path(self, peer_id: str) -> Path:
        _validate_peer_id(peer_id)
        return self._cursor_dir / f"{peer_id}.cursor"

    def _segment_dir(self, peer_id: str) -> Path:
        _validate_peer_id(peer_id)
        return self._segment_root / peer_id

    def writer_lock(self, owner: str) -> StateDirectoryLock:
        """Return the daemon-lifetime exclusive writer lock.

        Parameters
        ----------
        owner : str
            Operator-facing daemon or maintenance identity.

        Returns
        -------
        StateDirectoryLock
            Unacquired context manager for this state directory.

        Raises
        ------
        ValueError
            If owner is empty.
        """
        return StateDirectoryLock(self._root, owner)

    def cursor(self, peer_id: str) -> int:
        """Return the exact persisted cursor, or zero when absent.

        Parameters
        ----------
        peer_id : str
            Peer identifier.

        Returns
        -------
        int
            Non-negative persisted cursor.

        Raises
        ------
        JournalIntegrityError
            If the cursor is unreadable or malformed. Use read_events or
            inspect to also verify agreement with the journal tail.
        """
        path = self._cursor_path(peer_id)
        root_descriptor = open_owner_directory_nofollow(
            self._root,
            label="Fleet state directory",
        )
        if root_descriptor is None:  # pragma: no cover - missing_ok is false
            raise AssertionError("required Fleet state directory was not opened")
        cursor_descriptor = -1
        try:
            opened_cursor = open_owner_subdirectory_nofollow(
                root_descriptor,
                "cursor",
                label="peer-cursor directory",
            )
            if opened_cursor is None:  # pragma: no cover - missing_ok is false
                raise AssertionError("required peer-cursor directory was not opened")
            cursor_descriptor = opened_cursor
            return read_cursor_at(cursor_descriptor, path.name, peer_id)
        finally:
            if cursor_descriptor >= 0:  # pragma: no branch - open assigns or raises
                os.close(cursor_descriptor)
            os.close(root_descriptor)

    def peers(self) -> list[str]:
        """Return every peer with a journal or cursor file, sorted.

        Returns
        -------
        list[str]
            Peer identifiers represented by either durable surface.
        """
        journal_peers = {path.stem for path in self._journal_dir.glob("*.jsonl")}
        cursor_peers = {path.stem for path in self._cursor_dir.glob("*.cursor")}
        segment_peers: set[str] = set()
        if not self._segment_root.exists() and not self._segment_root.is_symlink():
            segment_entries = []
        else:
            try:
                segment_entries = list(self._segment_root.iterdir())
            except OSError as exc:
                raise JournalIntegrityError(f"journal segment root is unreadable: {exc}") from exc
        for entry in segment_entries:
            if not entry.is_dir():
                raise JournalIntegrityError(
                    f"journal segment root contains unexpected entry {entry.name!r}"
                )
            _validate_peer_id(entry.name)
            segment_peers.add(entry.name)
        return sorted(journal_peers | cursor_peers | segment_peers)

    def segment_state(self, peer_id: str, *, recover: bool = True) -> SegmentState:
        """Return the strictly verified segment chain and active suffix.

        Parameters
        ----------
        peer_id : str
            Peer journal key.

        Returns
        -------
        SegmentState
            Retained immutable segments, active suffix, and telemetry.
        """
        segment_dir = self._segment_dir(peer_id)
        if recover:
            recover_prune(segment_dir, peer_id)
        root_descriptor = open_owner_directory_nofollow(
            self._root,
            label="Fleet state directory",
        )
        if root_descriptor is None:  # pragma: no cover - missing_ok is false
            raise AssertionError("required Fleet state directory was not opened")
        try:
            return read_segment_state_at(root_descriptor, peer_id)
        finally:
            os.close(root_descriptor)

    def seal_active(self, peer_id: str, *, force: bool = False) -> SegmentState:
        """Seal one non-empty active suffix when forced or policy-bounded.

        Parameters
        ----------
        peer_id : str
            Peer journal key.
        force : bool
            Seal below thresholds for checkpoint creation.

        Returns
        -------
        SegmentState
            Verified postcondition state.
        """
        return seal_active_segment(
            self._journal_path(peer_id),
            self._segment_dir(peer_id),
            peer_id,
            self._policy,
            force=force,
        )

    def verified_checkpoint(self) -> JournalCheckpoint | None:
        """Load the checkpoint only when every segment proof still matches.

        Returns
        -------
        JournalCheckpoint | None
            Self-verified current checkpoint, or ``None`` before creation.

        Raises
        ------
        JournalIntegrityError
            If raw segments, cursor agreement, or checkpoint chain ancestry is
            invalid. A pruned manifest without its proving checkpoint fails.
        """
        return verify_checkpoint(self)

    def replay_plan(self) -> JournalReplayPlan:
        """Return the verified checkpoint plus only events after its cursors.

        Returns
        -------
        JournalReplayPlan
            Seed checkpoint and strict per-peer suffixes needed for startup.
        """
        return make_replay_plan(self)

    def create_checkpoint(
        self,
        *,
        clock: Callable[[], float] = time.time,
    ) -> JournalCheckpoint:
        """Seal active suffixes and persist a new global observed-state fold.

        Parameters
        ----------
        clock : Callable[[], float]
            UNIX clock stamped into the new checkpoint.

        Returns
        -------
        JournalCheckpoint
            Atomically persisted and post-verified checkpoint.
        """
        return persist_checkpoint(self, clock=clock)

    def _inspect_with_events_at(
        self,
        state_descriptor: int,
        cursor_descriptor: int,
        peer_id: str,
        checkpoint: JournalCheckpoint | None = None,
    ) -> tuple[JournalReport, list[StoredEvent]]:
        """Return a report and events beneath one held state-root generation."""
        try:
            state = read_segment_state_at(state_descriptor, peer_id)
            events = list(state.events)
        except JournalIntegrityError as exc:
            try:
                cursor: int | None = read_cursor_at(
                    cursor_descriptor,
                    f"{peer_id}.cursor",
                    peer_id,
                )
            except JournalIntegrityError:
                cursor = None
            return (
                JournalReport(
                    peer_id=peer_id,
                    status="corrupt",
                    cursor=cursor,
                    tail=None,
                    event_count=None,
                    repairable=False,
                    detail=str(exc)[:300],
                ),
                [],
            )
        tail = state.tail
        proof = checkpoint.peers.get(peer_id) if checkpoint is not None else None
        try:
            cursor = read_cursor_at(
                cursor_descriptor,
                f"{peer_id}.cursor",
                peer_id,
            )
        except JournalIntegrityError as exc:
            return (
                enrich_journal_report(
                    JournalReport(
                        peer_id=peer_id,
                        status="corrupt",
                        cursor=None,
                        tail=tail,
                        event_count=len(events),
                        repairable=False,
                        detail=str(exc)[:300],
                    ),
                    state,
                    proof,
                ),
                events,
            )
        if cursor == tail:
            return (
                enrich_journal_report(
                    JournalReport(
                        peer_id=peer_id,
                        status="healthy",
                        cursor=cursor,
                        tail=tail,
                        event_count=len(events),
                        repairable=False,
                        detail="cursor equals the strictly decoded journal tail",
                    ),
                    state,
                    proof,
                ),
                events,
            )
        if cursor > tail:
            detail = (
                f"cursor {cursor} is ahead of verified journal tail {tail}; "
                "stop the daemon and run journal repair-cursor"
            )
            status = "cursor_ahead"
            repairable = True
        else:
            detail = (
                f"cursor {cursor} is behind verified journal tail {tail}; "
                "automatic forward repair is forbidden"
            )
            status = "cursor_behind"
            repairable = False
        return (
            enrich_journal_report(
                JournalReport(
                    peer_id=peer_id,
                    status=status,
                    cursor=cursor,
                    tail=tail,
                    event_count=len(events),
                    repairable=repairable,
                    detail=detail,
                ),
                state,
                proof,
            ),
            events,
        )

    def _inspect_with_events(
        self,
        peer_id: str,
        checkpoint: JournalCheckpoint | None = None,
        *,
        recover: bool = True,
    ) -> tuple[JournalReport, list[StoredEvent]]:
        """Return a report plus decoded events beneath one held state root."""
        segment_dir = self._segment_dir(peer_id)
        if recover:
            recover_prune(segment_dir, peer_id)
        root_descriptor = open_owner_directory_nofollow(
            self._root,
            label="Fleet state directory",
        )
        if root_descriptor is None:  # pragma: no cover - missing_ok is false
            raise AssertionError("required Fleet state directory was not opened")
        cursor_descriptor = -1
        try:
            opened_cursor = open_owner_subdirectory_nofollow(
                root_descriptor,
                "cursor",
                label="peer-cursor directory",
            )
            if opened_cursor is None:  # pragma: no cover - missing_ok is false
                raise AssertionError("required peer-cursor directory was not opened")
            cursor_descriptor = opened_cursor
            return self._inspect_with_events_at(
                root_descriptor,
                cursor_descriptor,
                peer_id,
                checkpoint,
            )
        finally:
            if cursor_descriptor >= 0:  # pragma: no branch - open assigns or raises
                os.close(cursor_descriptor)
            os.close(root_descriptor)

    def inspect(
        self,
        peer_id: str,
        *,
        checkpoint: JournalCheckpoint | None = None,
    ) -> JournalReport:
        """Inspect one peer without hiding corruption behind an exception.

        Parameters
        ----------
        peer_id : str
            Peer identifier.
        checkpoint : JournalCheckpoint | None
            Verified checkpoint used to derive replay and prune telemetry.

        Returns
        -------
        JournalReport
            Bounded health, tail, cursor, and repairability report.
        """
        report, _events = self._inspect_with_events(peer_id, checkpoint)
        return report

    def read_events(self, peer_id: str, *, recover: bool = True) -> list[StoredEvent]:
        """Read a strict journal only when its cursor equals the tail.

        Parameters
        ----------
        peer_id : str
            Peer identifier.

        Returns
        -------
        list[StoredEvent]
            Strictly decoded events in file order.

        Raises
        ------
        JournalIntegrityError
            If the journal or cursor is invalid, non-monotonic, or mismatched.
        """
        report, events = self._inspect_with_events(peer_id, recover=recover)
        if not report.healthy:
            raise JournalIntegrityError(report.detail)
        return events

    def append_events(self, peer_id: str, events: list[StoredEvent]) -> int:
        """Durably record one observed peer batch before advancing its cursor.

        Parameters
        ----------
        peer_id : str
            Peer the events came from.
        events : list[StoredEvent]
            Complete candidate batch in strictly increasing sequence order.

        Returns
        -------
        int
            New verified journal tail, or the current tail for an empty batch.
            The first successful empty observation persists a zero-cursor marker
            so configured health can distinguish an empty peer from one never
            contacted.

        Raises
        ------
        JournalIntegrityError
            If existing state is inconsistent, the batch is invalid, or any
            journal-write, fsync, cursor-write, replace, or directory-fsync
            boundary fails. The cursor is never written before journal fsync.
        """
        segment_dir = self._segment_dir(peer_id)
        recover_prune(segment_dir, peer_id)
        root_descriptor = open_owner_directory_nofollow(
            self._root,
            label="Fleet state directory",
        )
        if root_descriptor is None:  # pragma: no cover - missing_ok is false
            raise AssertionError("required Fleet state directory was not opened")
        cursor_descriptor = -1
        journal_descriptor = -1
        cursor_filename = f"{peer_id}.cursor"
        try:
            opened_cursor = open_owner_subdirectory_nofollow(
                root_descriptor,
                "cursor",
                label="peer-cursor directory",
            )
            if opened_cursor is None:  # pragma: no cover - missing_ok is false
                raise AssertionError("required peer-cursor directory was not opened")
            cursor_descriptor = opened_cursor
            report, _stored_events = self._inspect_with_events_at(
                root_descriptor,
                cursor_descriptor,
                peer_id,
            )
            if not report.healthy:
                raise JournalIntegrityError(report.detail)
            current = read_cursor_at(cursor_descriptor, cursor_filename, peer_id)
            if not events:
                if not cursor_exists_at(cursor_descriptor, cursor_filename, peer_id):
                    replace_cursor_at(
                        cursor_descriptor,
                        cursor_filename,
                        peer_id,
                        current,
                    )
                return current
            encoded, last = encode_event_batch(peer_id, events, after_seq=current)
            opened_journal = open_owner_subdirectory_nofollow(
                root_descriptor,
                "journal",
                label="peer-journal directory",
            )
            if opened_journal is None:  # pragma: no cover - missing_ok is false
                raise AssertionError("required peer-journal directory was not opened")
            journal_descriptor = opened_journal
            append_journal_at(
                journal_descriptor,
                f"{peer_id}.jsonl",
                peer_id,
                encoded,
            )
            replace_cursor_at(cursor_descriptor, cursor_filename, peer_id, last)
            seal_active_segment_at(
                root_descriptor,
                peer_id,
                self._policy,
            )
            return last
        finally:
            if journal_descriptor >= 0:
                os.close(journal_descriptor)
            if cursor_descriptor >= 0:  # pragma: no branch - required before transaction work
                os.close(cursor_descriptor)
            os.close(root_descriptor)

    def repair_cursor(self, peer_id: str) -> JournalReport:
        """Move an ahead cursor back to the verified journal tail.

        Parameters
        ----------
        peer_id : str
            Peer identifier.

        Returns
        -------
        JournalReport
            Healthy post-repair report, or the unchanged healthy report.

        Raises
        ------
        JournalIntegrityError
            If the journal is corrupt, the cursor is unreadable or behind, or
            durable cursor replacement fails. No journal event is modified.
        """
        report, _events = self._inspect_with_events(peer_id)
        if report.healthy:
            return report
        if not report.repairable or report.tail is None:
            raise JournalIntegrityError(f"cursor repair refused for {peer_id!r}: {report.detail}")
        replace_cursor(self._cursor_path(peer_id), peer_id, report.tail)
        repaired = self.inspect(peer_id)
        if not repaired.healthy:
            raise JournalIntegrityError(
                f"cursor repair did not restore consistency for {peer_id!r}: {repaired.detail}"
            )
        return repaired
