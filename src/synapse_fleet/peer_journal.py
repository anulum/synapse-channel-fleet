# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — crash-consistent per-peer event mirror
"""Coordinate strict journal decoding, durable writes, locking, and repair."""

from __future__ import annotations

import re
from pathlib import Path

from synapse_channel.core.persistence import StoredEvent

from synapse_fleet.journal_codec import (
    JournalIntegrityError,
    decode_journal,
    encode_event_batch,
)
from synapse_fleet.journal_lock import JournalLockError, StateDirectoryLock
from synapse_fleet.journal_recovery import JournalReport
from synapse_fleet.journal_storage import (
    append_journal,
    read_cursor,
    read_journal,
    replace_cursor,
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

    def __init__(self, state_dir: str | Path) -> None:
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
        self._cursor_dir = self._root / "cursor"
        try:
            self._journal_dir.mkdir(parents=True, exist_ok=True)
            self._cursor_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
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
        return read_cursor(self._cursor_path(peer_id), peer_id)

    def peers(self) -> list[str]:
        """Return every peer with a journal or cursor file, sorted.

        Returns
        -------
        list[str]
            Peer identifiers represented by either durable surface.
        """
        journal_peers = {path.stem for path in self._journal_dir.glob("*.jsonl")}
        cursor_peers = {path.stem for path in self._cursor_dir.glob("*.cursor")}
        return sorted(journal_peers | cursor_peers)

    def _inspect_with_events(self, peer_id: str) -> tuple[JournalReport, list[StoredEvent]]:
        """Return a report plus decoded events without raising on corruption."""
        journal_path = self._journal_path(peer_id)
        cursor_path = self._cursor_path(peer_id)
        try:
            events = decode_journal(peer_id, read_journal(journal_path, peer_id))
        except JournalIntegrityError as exc:
            try:
                cursor: int | None = read_cursor(cursor_path, peer_id)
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
        tail = events[-1].seq if events else 0
        try:
            cursor = read_cursor(cursor_path, peer_id)
        except JournalIntegrityError as exc:
            return (
                JournalReport(
                    peer_id=peer_id,
                    status="corrupt",
                    cursor=None,
                    tail=tail,
                    event_count=len(events),
                    repairable=False,
                    detail=str(exc)[:300],
                ),
                events,
            )
        if cursor == tail:
            return (
                JournalReport(
                    peer_id=peer_id,
                    status="healthy",
                    cursor=cursor,
                    tail=tail,
                    event_count=len(events),
                    repairable=False,
                    detail="cursor equals the strictly decoded journal tail",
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
            JournalReport(
                peer_id=peer_id,
                status=status,
                cursor=cursor,
                tail=tail,
                event_count=len(events),
                repairable=repairable,
                detail=detail,
            ),
            events,
        )

    def inspect(self, peer_id: str) -> JournalReport:
        """Inspect one peer without hiding corruption behind an exception.

        Parameters
        ----------
        peer_id : str
            Peer identifier.

        Returns
        -------
        JournalReport
            Bounded health, tail, cursor, and repairability report.
        """
        report, _events = self._inspect_with_events(peer_id)
        return report

    def read_events(self, peer_id: str) -> list[StoredEvent]:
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
        report, events = self._inspect_with_events(peer_id)
        if not report.healthy:
            raise JournalIntegrityError(report.detail)
        return events

    def append_events(self, peer_id: str, events: list[StoredEvent]) -> int:
        """Durably append one fully validated batch before advancing its cursor.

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

        Raises
        ------
        JournalIntegrityError
            If existing state is inconsistent, the batch is invalid, or any
            journal-write, fsync, cursor-write, replace, or directory-fsync
            boundary fails. The cursor is never written before journal fsync.
        """
        existing = self.read_events(peer_id)
        current = existing[-1].seq if existing else 0
        if not events:
            return current
        encoded, last = encode_event_batch(peer_id, events, after_seq=current)
        append_journal(self._journal_path(peer_id), peer_id, encoded)
        replace_cursor(self._cursor_path(peer_id), peer_id, last)
        return last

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
