# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — durable per-peer event mirror
"""Durable mirror of each peer hub's event log.

The open-source follower keeps its cursors in memory; the fleet daemon
must survive restarts. This journal is the daemon's source of truth: one
append-only JSONL file per peer holding the fetched events, plus an
atomically written cursor file with the highest mirrored ``seq``. On
restart the daemon replays the journal through the follower and resumes
network polling exactly past the mirror. Malformed or non-monotonic data
refuses loudly (fail-closed) — a corrupt mirror is an operator restore,
never a silent skip.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from synapse_channel.core.persistence import StoredEvent

_PEER_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class JournalIntegrityError(RuntimeError):
    """The on-disk mirror is malformed or out of order."""


def _validate_peer_id(peer_id: str) -> None:
    """Require a filesystem-safe peer identifier.

    Parameters
    ----------
    peer_id : str
        Candidate peer id (used in file names).

    Raises
    ------
    ValueError
        If the id is empty, starts with a separator, or contains
        characters outside ``[A-Za-z0-9._-]``.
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
        Daemon state directory; ``journal/`` and ``cursor/`` are created
        beneath it.
    """

    def __init__(self, state_dir: str | Path) -> None:
        """Create the journal layout under ``state_dir``."""
        root = Path(state_dir)
        self._journal_dir = root / "journal"
        self._cursor_dir = root / "cursor"
        self._journal_dir.mkdir(parents=True, exist_ok=True)
        self._cursor_dir.mkdir(parents=True, exist_ok=True)

    def _journal_path(self, peer_id: str) -> Path:
        _validate_peer_id(peer_id)
        return self._journal_dir / f"{peer_id}.jsonl"

    def _cursor_path(self, peer_id: str) -> Path:
        _validate_peer_id(peer_id)
        return self._cursor_dir / f"{peer_id}.cursor"

    def cursor(self, peer_id: str) -> int:
        """Return the highest mirrored ``seq`` for a peer (0 if none).

        Parameters
        ----------
        peer_id : str
            Peer identifier.

        Returns
        -------
        int
            Persisted cursor value.

        Raises
        ------
        JournalIntegrityError
            If the cursor file exists but does not hold an integer.
        """
        path = self._cursor_path(peer_id)
        if not path.exists():
            return 0
        raw = path.read_text().strip()
        try:
            return int(raw)
        except ValueError as exc:
            raise JournalIntegrityError(f"cursor file for {peer_id!r} is corrupt: {raw!r}") from exc

    def peers(self) -> list[str]:
        """Return every peer with a journal file, sorted.

        Returns
        -------
        list[str]
            Peer identifiers.
        """
        return sorted(path.stem for path in self._journal_dir.glob("*.jsonl"))

    def append_events(self, peer_id: str, events: list[StoredEvent]) -> int:
        """Mirror new events and advance the persisted cursor.

        Parameters
        ----------
        peer_id : str
            Peer the events came from.
        events : list[StoredEvent]
            Events in ascending ``seq`` order, all strictly newer than
            the persisted cursor.

        Returns
        -------
        int
            The new cursor value (highest appended ``seq``); the current
            cursor when ``events`` is empty.

        Raises
        ------
        JournalIntegrityError
            If any event's ``seq`` is not strictly greater than the one
            before it (or the persisted cursor) — the batch is refused
            whole, nothing is written.
        """
        current = self.cursor(peer_id)
        if not events:
            return current
        last = current
        for event in events:
            if event.seq <= last:
                raise JournalIntegrityError(
                    f"non-monotonic seq for {peer_id!r}: {event.seq} after {last}"
                )
            last = event.seq
        lines = "".join(
            json.dumps(
                {"seq": e.seq, "ts": e.ts, "kind": e.kind, "payload": e.payload},
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
            for e in events
        )
        with self._journal_path(peer_id).open("a", encoding="utf-8") as handle:
            handle.write(lines)
            handle.flush()
        cursor_path = self._cursor_path(peer_id)
        temporary = cursor_path.with_suffix(".cursor.new")
        temporary.write_text(str(last))
        temporary.replace(cursor_path)
        return last

    def read_events(self, peer_id: str) -> list[StoredEvent]:
        """Read the full mirrored log for one peer.

        Parameters
        ----------
        peer_id : str
            Peer identifier.

        Returns
        -------
        list[StoredEvent]
            Mirrored events in file order (ascending ``seq``); empty when
            no journal exists.

        Raises
        ------
        JournalIntegrityError
            If a line is not valid JSON or lacks the event fields.
        """
        path = self._journal_path(peer_id)
        if not path.exists():
            return []
        events: list[StoredEvent] = []
        with path.open(encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    body = json.loads(line)
                    events.append(
                        StoredEvent(
                            seq=int(body["seq"]),
                            ts=float(body["ts"]),
                            kind=str(body["kind"]),
                            payload=dict(body["payload"]),
                        )
                    )
                except (KeyError, TypeError, ValueError) as exc:
                    raise JournalIntegrityError(
                        f"journal for {peer_id!r} corrupt at line {line_number}: {exc}"
                    ) from exc
        return events
