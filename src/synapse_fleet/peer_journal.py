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
import stat
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from types import TracebackType
from typing import Literal, cast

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
from synapse_fleet.journal_filesystem import names_at, stat_at
from synapse_fleet.journal_lock import JournalLockError, StateDirectoryLock
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_recovery import JournalReport, enrich_journal_report
from synapse_fleet.journal_replay import JournalReplayPlan
from synapse_fleet.journal_retention import recover_prune, recover_prune_at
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

MAX_JOURNAL_DIRECTORY_ENTRIES = 4_097
"""Largest bounded peer directory, including the journal segment root."""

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


def _bounded_directory_names(directory_descriptor: int, *, label: str) -> list[str]:
    """Enumerate one held directory without admitting an unbounded entry set."""
    names: list[str] = []
    try:
        for name in names_at(directory_descriptor):
            names.append(name)
            if len(names) > MAX_JOURNAL_DIRECTORY_ENTRIES:
                raise JournalIntegrityError(
                    f"{label} exceeds the {MAX_JOURNAL_DIRECTORY_ENTRIES}-entry safety bound"
                )
    except JournalIntegrityError:
        raise
    except OSError:
        raise JournalIntegrityError(f"{label} is unreadable") from None
    return names


def _peer_leaf_names(
    directory_descriptor: int,
    *,
    suffix: str,
    label: str,
) -> set[str]:
    """Return peer ids from regular matching leaves beneath a held directory."""
    peers: set[str] = set()
    for name in _bounded_directory_names(directory_descriptor, label=label):
        if not name.endswith(suffix):
            continue
        peer_id = name[: -len(suffix)]
        _validate_peer_id(peer_id)
        try:
            metadata = stat_at(directory_descriptor, name)
        except OSError:
            raise JournalIntegrityError(f"{label} entry {name!r} is unreadable") from None
        if not stat.S_ISREG(metadata.st_mode):
            raise JournalIntegrityError(f"{label} contains unexpected entry {name!r}")
        peers.add(peer_id)
    return peers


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
        self._active_lease: StateDirectoryLock | None = None
        if not create:
            return
        try:
            ensure_owner_directory(self._root, label="Fleet state directory")
            ensure_owner_directory(self._journal_dir, label="peer-journal directory")
            ensure_owner_directory(self._cursor_dir, label="peer-cursor directory")
            ensure_owner_directory(self._segment_root, label="journal segment root")
        except JournalIntegrityError:
            raise JournalIntegrityError("cannot create peer-journal layout") from None

    @property
    def state_dir(self) -> Path:
        """Return the retained state directory.

        Returns
        -------
        Path
            Root containing journals, cursors, and the writer lock.
        """
        return self._root

    @property
    def has_writer_lease(self) -> bool:
        """Return whether this journal owns an active writer generation."""
        return self._active_lease is not None

    @property
    def writer_generation(self) -> tuple[int, int, str] | None:
        """Return the active writer's root identity and correlation marker."""
        lease = self._active_lease
        if lease is None or lease.root_identity is None or lease.generation is None:
            return None
        device, inode = lease.root_identity
        return device, inode, lease.generation

    def check_writer_attached(self) -> None:
        """Require the active writer to remain attached before external output."""
        lease = self._active_lease
        if lease is None:
            raise JournalLockError("journal has no active writer lease")
        lease.check_attached()

    @contextmanager
    def writer_root(self) -> Iterator[int]:
        """Borrow the pinned root for one complete writer-owned operation."""
        lease = self._active_lease
        if lease is None:
            raise JournalLockError("journal has no active writer lease")
        with lease.borrow_root() as descriptor:
            yield descriptor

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
        return _JournalWriterLock(self, owner)

    @contextmanager
    def _state_root(self, *, missing_ok: bool = False) -> Iterator[int | None]:
        """Use the active writer generation or safely open one read-only root."""
        lease = self._active_lease
        if lease is not None:
            with lease.borrow_root() as descriptor:
                yield descriptor
            return
        opened_descriptor = open_owner_directory_nofollow(
            self._root,
            label="Fleet state directory",
            missing_ok=missing_ok,
        )
        try:
            yield opened_descriptor
        finally:
            if opened_descriptor is not None:
                os.close(opened_descriptor)

    def _recover_prune(self, peer_id: str) -> None:
        """Recover one peer through held native directories or an active lease."""
        self._segment_dir(peer_id)
        if self._active_lease is None and os.name != "nt":
            recover_prune(self._segment_dir(peer_id), peer_id)
            return
        with self._state_root() as root_descriptor:
            if root_descriptor is None:  # pragma: no cover - missing_ok is false
                raise AssertionError("required Fleet state directory was not opened")
            recover_prune_at(root_descriptor, peer_id)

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
        with self._state_root() as root_descriptor:
            if root_descriptor is None:  # pragma: no cover - missing_ok is false
                raise AssertionError("required Fleet state directory was not opened")
            return self.cursor_at(root_descriptor, peer_id)

    def cursor_at(self, state_descriptor: int, peer_id: str) -> int:
        """Return one cursor beneath a held owner state root."""
        path = self._cursor_path(peer_id)
        cursor_descriptor = open_owner_subdirectory_nofollow(
            state_descriptor,
            "cursor",
            label="peer-cursor directory",
        )
        if cursor_descriptor is None:  # pragma: no cover - missing_ok is false
            raise AssertionError("required peer-cursor directory was not opened")
        try:
            return read_cursor_at(cursor_descriptor, path.name, peer_id)
        finally:
            os.close(cursor_descriptor)

    def peers_at(self, state_descriptor: int) -> list[str]:
        """Return every peer beneath one held owner state root.

        Returns
        -------
        list[str]
            Peer identifiers represented by either durable surface.
        """
        journal_descriptor = -1
        cursor_descriptor = -1
        segment_root_descriptor = -1
        try:
            opened_journal = open_owner_subdirectory_nofollow(
                state_descriptor,
                "journal",
                label="peer-journal directory",
                missing_ok=True,
            )
            if opened_journal is not None:
                journal_descriptor = opened_journal
                opened_segment_root = open_owner_subdirectory_nofollow(
                    journal_descriptor,
                    "segments",
                    label="journal segment root",
                    missing_ok=True,
                )
                if opened_segment_root is not None:
                    segment_root_descriptor = opened_segment_root
            opened_cursor = open_owner_subdirectory_nofollow(
                state_descriptor,
                "cursor",
                label="peer-cursor directory",
                missing_ok=True,
            )
            if opened_cursor is not None:
                cursor_descriptor = opened_cursor
            journal_peers = (
                _peer_leaf_names(
                    journal_descriptor,
                    suffix=".jsonl",
                    label="peer-journal directory",
                )
                if journal_descriptor >= 0
                else set()
            )
            cursor_peers = (
                _peer_leaf_names(
                    cursor_descriptor,
                    suffix=".cursor",
                    label="peer-cursor directory",
                )
                if cursor_descriptor >= 0
                else set()
            )
            segment_peers: set[str] = set()
            if segment_root_descriptor >= 0:
                for name in _bounded_directory_names(
                    segment_root_descriptor,
                    label="journal segment root",
                ):
                    _validate_peer_id(name)
                    try:
                        metadata = stat_at(segment_root_descriptor, name)
                    except OSError:
                        raise JournalIntegrityError(
                            f"journal segment root entry {name!r} is unreadable"
                        ) from None
                    if not stat.S_ISDIR(metadata.st_mode):
                        raise JournalIntegrityError(
                            f"journal segment root contains unexpected entry {name!r}"
                        )
                    segment_descriptor = open_owner_subdirectory_nofollow(
                        segment_root_descriptor,
                        name,
                        label=f"segment directory for {name!r}",
                    )
                    if segment_descriptor is None:  # pragma: no cover - missing_ok is false
                        raise AssertionError("required peer segment directory was not opened")
                    os.close(segment_descriptor)
                    segment_peers.add(name)
            return sorted(journal_peers | cursor_peers | segment_peers)
        finally:
            if segment_root_descriptor >= 0:
                os.close(segment_root_descriptor)
            if cursor_descriptor >= 0:
                os.close(cursor_descriptor)
            if journal_descriptor >= 0:
                os.close(journal_descriptor)

    def peers(self) -> list[str]:
        """Return every peer with a journal or cursor file, sorted."""
        with self._state_root(missing_ok=True) as root_descriptor:
            if root_descriptor is None:
                return []
            return self.peers_at(root_descriptor)

    @contextmanager
    def checkpoint_root(self) -> Iterator[int]:
        """Recover pending prunes and retain one root through a checkpoint fold."""
        with self._state_root() as root_descriptor:
            if root_descriptor is None:  # pragma: no cover - missing_ok is false
                raise AssertionError("required Fleet state directory was not opened")
            for peer_id in self.peers_at(root_descriptor):
                recover_prune_at(root_descriptor, peer_id)
            yield root_descriptor

    def segment_state(self, peer_id: str, *, recover: bool = True) -> SegmentState:
        """Return the strictly verified segment chain and active suffix.

        Parameters
        ----------
        peer_id : str
            Peer journal key.
        recover : bool, default True
            Reconcile an interrupted prune before reading. False leaves pending
            intent untouched and still rejects an inconsistent segment layout.

        Returns
        -------
        SegmentState
            Retained immutable segments, active suffix, and telemetry.
        """
        if recover:
            self._recover_prune(peer_id)
        with self._state_root() as root_descriptor:
            if root_descriptor is None:  # pragma: no cover - missing_ok is false
                raise AssertionError("required Fleet state directory was not opened")
            return read_segment_state_at(root_descriptor, peer_id)

    def segment_state_at(self, state_descriptor: int, peer_id: str) -> SegmentState:
        """Return one strictly verified peer state beneath a held root."""
        self._segment_dir(peer_id)
        return read_segment_state_at(state_descriptor, peer_id)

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
        if self._active_lease is not None or os.name == "nt":
            with self._state_root() as root_descriptor:
                if root_descriptor is None:  # pragma: no cover - missing_ok is false
                    raise AssertionError("required Fleet state directory was not opened")
                return self.seal_active_at(root_descriptor, peer_id, force=force)
        return seal_active_segment(
            self._journal_path(peer_id),
            self._segment_dir(peer_id),
            peer_id,
            self._policy,
            force=force,
        )

    def seal_active_at(
        self,
        state_descriptor: int,
        peer_id: str,
        *,
        force: bool = False,
    ) -> SegmentState:
        """Seal one active suffix beneath a held owner state root."""
        self._segment_dir(peer_id)
        return seal_active_segment_at(
            state_descriptor,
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
        if recover:
            self._recover_prune(peer_id)
        with self._state_root() as root_descriptor:
            if root_descriptor is None:  # pragma: no cover - missing_ok is false
                raise AssertionError("required Fleet state directory was not opened")
            return self._inspect_with_events_open(root_descriptor, peer_id, checkpoint)

    def _inspect_with_events_open(
        self,
        root_descriptor: int,
        peer_id: str,
        checkpoint: JournalCheckpoint | None,
    ) -> tuple[JournalReport, list[StoredEvent]]:
        """Inspect one peer under a root descriptor owned by the caller."""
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

    def inspect_readonly(self, peer_id: str) -> JournalReport:
        """Observe an existing mirror beneath one root without creating or recovering it.

        Parameters
        ----------
        peer_id : str
            Filesystem-safe peer identifier to inspect.

        Returns
        -------
        JournalReport
            Cursor and integrity from the same held root. A missing root or
            layout without retained peers represents an empty mirror; unsafe
            entries and incomplete layouts containing peer data still refuse.

        Raises
        ------
        JournalIntegrityError
            If root custody or retained layout inspection cannot be established.
        ValueError
            If the peer identifier is invalid.
        """
        return self.inspect_readonly_many((peer_id,))[peer_id]

    def inspect_readonly_many(self, peer_ids: Sequence[str]) -> dict[str, JournalReport]:
        """Observe requested peers through one bounded inventory and one held root.

        Parameters
        ----------
        peer_ids : Sequence[str]
            Peer identifiers. Duplicate identifiers share the same report.

        Returns
        -------
        dict[str, JournalReport]
            Cursor and integrity reports without creation, repair or recovery.
            An empty request performs no filesystem observation.

        Raises
        ------
        JournalIntegrityError
            If retained inventory is invalid or secure inspection is unavailable.
        ValueError
            If a peer identifier is invalid or the request is one string.
        """
        if isinstance(peer_ids, str):
            raise ValueError("peer_ids must be a sequence of peer identifiers, not one string")
        requested = dict.fromkeys(peer_ids)
        for peer_id in requested:
            _validate_peer_id(peer_id)
        if not requested:
            return {}
        with self._state_root(missing_ok=True) as root_descriptor:
            try:
                retained = [] if root_descriptor is None else self.peers_at(root_descriptor)
            except ValueError:
                raise JournalIntegrityError(
                    "retained peer inventory has an invalid identifier"
                ) from None
            if not retained:
                return {
                    peer_id: JournalReport(
                        peer_id=peer_id,
                        status="healthy",
                        cursor=0,
                        tail=0,
                        event_count=0,
                        repairable=False,
                        detail="local mirror not initialised",
                    )
                    for peer_id in requested
                }
            # A missing root produced an empty retained list and returned above.
            retained_root = cast(int, root_descriptor)
            return {
                peer_id: self._inspect_with_events_open(retained_root, peer_id, None)[0]
                for peer_id in requested
            }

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
        recover : bool, default True
            Reconcile an interrupted prune before inspection. False preserves
            pending intent while enforcing the same journal and cursor checks.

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
        self._recover_prune(peer_id)
        with self._state_root() as root_descriptor:
            if root_descriptor is None:  # pragma: no cover - missing_ok is false
                raise AssertionError("required Fleet state directory was not opened")
            return self._append_events_open(root_descriptor, peer_id, events)

    def _append_events_open(
        self,
        root_descriptor: int,
        peer_id: str,
        events: list[StoredEvent],
    ) -> int:
        """Append a verified batch beneath one caller-owned root descriptor."""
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
        if self._active_lease is None:
            replace_cursor(self._cursor_path(peer_id), peer_id, report.tail)
        else:
            with self._state_root() as root_descriptor:
                if root_descriptor is None:  # pragma: no cover - missing_ok is false
                    raise AssertionError("required Fleet state directory was not opened")
                cursor_descriptor = open_owner_subdirectory_nofollow(
                    root_descriptor, "cursor", label="peer-cursor directory"
                )
                if cursor_descriptor is None:  # pragma: no cover - missing_ok is false
                    raise AssertionError("required peer-cursor directory was not opened")
                try:
                    replace_cursor_at(cursor_descriptor, f"{peer_id}.cursor", peer_id, report.tail)
                finally:
                    os.close(cursor_descriptor)
        repaired = self.inspect(peer_id)
        if not repaired.healthy:
            raise JournalIntegrityError(
                f"cursor repair did not restore consistency for {peer_id!r}: {repaired.detail}"
            )
        return repaired


class _JournalWriterLock(StateDirectoryLock):
    """Bind one acquired writer lease to its journal facade."""

    def __init__(self, journal: PeerJournal, owner: str) -> None:
        """Keep the journal reference until context entry."""
        super().__init__(journal.state_dir, owner)
        self._journal = journal

    def __enter__(self) -> _JournalWriterLock:
        """Acquire the configured identity and publish the pinned root."""
        if self._journal._active_lease is not None:
            raise JournalLockError("journal already has an active writer lease")
        super().__enter__()
        self._journal._active_lease = self
        return self

    def __exit__(
        self,
        exception_type: type[BaseException] | None,
        exception: BaseException | None,
        traceback: TracebackType | None,
    ) -> Literal[False]:
        """Drain operations before unbinding and releasing the lease."""
        try:
            return super().__exit__(exception_type, exception, traceback)
        finally:
            if self._journal._active_lease is self:
                self._journal._active_lease = None
