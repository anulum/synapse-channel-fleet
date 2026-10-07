# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — verified peer-journal snapshot for federated OTel export
"""Load complete, fresh multi-hub evidence before an OTel network export.

The Fleet daemon mirrors peers into strict journals and records per-peer cursor,
freshness, drain, failure, and clock evidence in its status snapshot. Export is
permitted only when both durable layers agree exactly. Retention-pruned history
is refused because an OTel trace cannot honestly reconstruct events the mirror
no longer holds.

The existing journal writer lock protects the snapshot, then is released before
the caller contacts a collector. Running daemons therefore need one clean stop
or a completed ``sync run --once`` before export.
"""

from __future__ import annotations

import json
import math
import os
import stat
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from synapse_channel.core.causality import DEFAULT_MAX_GRAPH_NODES, GRAPH_KINDS
from synapse_channel.core.merkle import build_root
from synapse_channel.core.persistence import StoredEvent

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_filesystem import stat_at
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_status import STATUS_FILE_NAME

DEFAULT_MAX_STATUS_AGE_SECONDS = 300.0
"""Default maximum age of the status snapshot and last successful poll."""

DEFAULT_MAX_CLOCK_SKEW_SECONDS = 5.0
"""Default absolute local-minus-peer clock skew accepted for merged order."""

MAX_STATUS_BYTES = 1024 * 1024
"""Maximum bytes read from the daemon status snapshot."""


@dataclass(frozen=True)
class HubJournalSnapshot:
    """One complete peer log and its verified export evidence.

    Attributes
    ----------
    hub_id : str
        Peer hub id and journal key.
    events : tuple[StoredEvent, ...]
        Complete unpruned peer log.
    cursor : int
        Exact journal tail and sync-status cursor.
    merkle_root : str
        RFC 6962 root over ``events``.
    clock_skew_seconds : float
        Last measured local-minus-peer clock skew.
    status_written_at : float
        Daemon status snapshot timestamp.
    last_success_at : float
        Last successful completed peer drain timestamp.
    """

    hub_id: str
    events: tuple[StoredEvent, ...]
    cursor: int
    merkle_root: str
    clock_skew_seconds: float
    status_written_at: float
    last_success_at: float

    @property
    def event_count(self) -> int:
        """Return the number of complete mirrored events."""
        return len(self.events)

    @property
    def first_seq(self) -> int:
        """Return the first source sequence, or zero for an empty log."""
        return self.events[0].seq if self.events else 0

    @property
    def last_seq(self) -> int:
        """Return the last source sequence, or zero for an empty log."""
        return self.events[-1].seq if self.events else 0


@dataclass(frozen=True)
class FederatedJournalSnapshot:
    """A complete, bounded, fresh journal snapshot for several hubs.

    Attributes
    ----------
    local_id : str
        Fleet identity that produced the status evidence.
    captured_at : float
        Local clock time at verification.
    hubs : tuple[HubJournalSnapshot, ...]
        Verified hubs in sorted id order.
    graph_event_count : int
        Core causality event kinds across the complete union.
    """

    local_id: str
    captured_at: float
    hubs: tuple[HubJournalSnapshot, ...]
    graph_event_count: int

    def logs(self) -> dict[str, tuple[StoredEvent, ...]]:
        """Return the complete event mapping accepted by the pure projector."""
        return {hub.hub_id: hub.events for hub in self.hubs}


class _DuplicateStatusField(ValueError):
    """Internal strict-JSON signal carrying a duplicate field name."""


def load_federated_journal(
    state_dir: str | Path,
    *,
    max_nodes: int | None = DEFAULT_MAX_GRAPH_NODES,
    max_status_age: float = DEFAULT_MAX_STATUS_AGE_SECONDS,
    max_clock_skew: float = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    clock: Callable[[], float] = time.time,
) -> FederatedJournalSnapshot:
    """Load a complete multi-peer snapshot or refuse before export.

    Parameters
    ----------
    state_dir : str or pathlib.Path
        Fleet daemon state directory after a completed sync cycle.
    max_nodes : int or None, optional
        Maximum Core causality events across all logs; zero or ``None`` lifts
        the bound.
    max_status_age : float, optional
        Maximum seconds since both status write and peer success.
    max_clock_skew : float, optional
        Maximum absolute local-minus-peer skew for every hub.
    clock : collections.abc.Callable[[], float], optional
        Local UNIX clock sampled once.

    Returns
    -------
    FederatedJournalSnapshot
        Complete peer logs plus their provenance and clock evidence.

    Raises
    ------
    JournalIntegrityError
        If filesystem, status, cursor, retention, freshness, or clock evidence
        is incomplete or inconsistent.
    ValueError
        If a caller-supplied bound is invalid.
    """
    node_limit = _node_limit(max_nodes)
    age_limit = _finite_nonnegative(max_status_age, "maximum status age")
    skew_limit = _finite_nonnegative(max_clock_skew, "maximum clock skew")
    captured_at = _finite_number(clock(), "local export clock")
    root = Path(state_dir)
    if root.is_symlink() or not root.is_dir():
        raise JournalIntegrityError("OTel export state directory must be a real directory")

    journal = PeerJournal(root)
    with journal.writer_lock("otel-export-snapshot"):
        with journal.writer_root() as state_descriptor:
            status_document = _load_status_at(state_descriptor)
        local_id, written_at, status_peers = _status_index(status_document)
        _fresh_age(captured_at, written_at, age_limit, "status snapshot")
        checkpoint = journal.verified_checkpoint()
        peer_ids = journal.peers()
        if len(peer_ids) < 2:
            raise JournalIntegrityError("federated OTel export requires at least two peer journals")
        if set(peer_ids) != status_peers.keys():
            raise JournalIntegrityError("status peers do not exactly match durable peer journals")

        snapshots: list[HubJournalSnapshot] = []
        graph_events = 0
        for peer_id in sorted(peer_ids):
            report = journal.inspect(peer_id, checkpoint=checkpoint)
            if not report.healthy:
                raise JournalIntegrityError(f"peer {peer_id!r} is not healthy: {report.detail}")
            if report.base_last_seq not in (None, 0):
                raise JournalIntegrityError(
                    f"peer {peer_id!r} history was pruned through seq {report.base_last_seq}"
                )
            events = tuple(journal.read_events(peer_id))
            peer_status = status_peers[peer_id]
            cursor, skew, last_success = _peer_status(
                peer_id,
                peer_status,
                written_at=written_at,
                captured_at=captured_at,
                max_age=age_limit,
                max_skew=skew_limit,
            )
            if cursor != journal.cursor(peer_id) or cursor != (events[-1].seq if events else 0):
                raise JournalIntegrityError(
                    f"status, cursor, and journal tail disagree for peer {peer_id!r}"
                )
            graph_events += sum(event.kind in GRAPH_KINDS for event in events)
            if node_limit and graph_events > node_limit:
                raise JournalIntegrityError(
                    f"federated OTel graph exceeds the {node_limit}-event safety bound"
                )
            commitment = build_root(events)
            snapshots.append(
                HubJournalSnapshot(
                    hub_id=peer_id,
                    events=events,
                    cursor=cursor,
                    merkle_root=commitment.root,
                    clock_skew_seconds=skew,
                    status_written_at=written_at,
                    last_success_at=last_success,
                )
            )
        journal.check_writer_attached()

    return FederatedJournalSnapshot(
        local_id=local_id,
        captured_at=captured_at,
        hubs=tuple(snapshots),
        graph_event_count=graph_events,
    )


def _load_status_at(state_descriptor: int) -> Mapping[str, object]:
    """Read strict status beneath the writer's pinned state root."""
    try:
        metadata = stat_at(state_descriptor, STATUS_FILE_NAME)
    except OSError:
        raise JournalIntegrityError("OTel export status snapshot is unavailable") from None
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise JournalIntegrityError(
            "OTel export status snapshot must be a regular non-symlink file"
        )
    if metadata.st_size > MAX_STATUS_BYTES:
        raise JournalIntegrityError("OTel export status snapshot exceeds the size bound")
    return _decode_status(
        _read_stable_status(Path(STATUS_FILE_NAME), state_descriptor=state_descriptor)
    )


def _decode_status(raw: bytes) -> Mapping[str, object]:
    """Decode the OTel status contract after a bounded stable read."""
    try:
        document: object = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except _DuplicateStatusField as exc:
        raise JournalIntegrityError(f"OTel export status repeats field {str(exc)!r}") from None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise JournalIntegrityError("OTel export status is unreadable strict JSON") from None
    if not isinstance(document, Mapping):
        raise JournalIntegrityError("OTel export status must contain a JSON object")
    return cast("Mapping[str, object]", document)


def _read_stable_status(path: Path, *, state_descriptor: int) -> bytes:
    """Read one bounded status snapshot through a non-following descriptor."""
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        if os.name == "nt":
            from synapse_fleet.nt_file_ops import open_leaf_at

            descriptor = open_leaf_at(state_descriptor, path.name)
        else:
            descriptor = os.open(path.name, flags | os.O_NONBLOCK, dir_fd=state_descriptor)
    except OSError:
        raise JournalIntegrityError("OTel export status snapshot is unavailable") from None
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise JournalIntegrityError(
                "OTel export status snapshot must be a regular non-symlink file"
            )
        if before.st_size > MAX_STATUS_BYTES:
            raise JournalIntegrityError("OTel export status snapshot exceeds the size bound")
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = -1
            raw = handle.read(MAX_STATUS_BYTES + 1)
            after = os.fstat(handle.fileno())
        if len(raw) > MAX_STATUS_BYTES:
            raise JournalIntegrityError("OTel export status snapshot exceeds the size bound")
        if len(raw) != before.st_size or _status_file_identity(before) != _status_file_identity(
            after
        ):
            raise JournalIntegrityError("OTel export status snapshot changed while it was read")
        return raw
    except OSError:
        raise JournalIntegrityError("OTel export status snapshot is unreadable") from None
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _status_file_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int]:
    """Return fields that expose replacement or same-size mutation."""
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build one JSON object while refusing duplicate keys."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateStatusField(key)
        result[key] = value
    return result


def _status_index(
    document: Mapping[str, object],
) -> tuple[str, float, dict[str, Mapping[str, object]]]:
    """Validate the status envelope and index unique peer objects."""
    local_id = document.get("local_id")
    if not isinstance(local_id, str) or not local_id:
        raise JournalIntegrityError("OTel export status local_id is invalid")
    written_at = _status_number(document.get("written_at"), "status written_at")
    raw_peers = document.get("peers")
    if not isinstance(raw_peers, list):
        raise JournalIntegrityError("OTel export status peers must be a list")
    peers: dict[str, Mapping[str, object]] = {}
    for raw_peer in raw_peers:
        if not isinstance(raw_peer, Mapping):
            raise JournalIntegrityError("OTel export status peer row must be an object")
        row = cast("Mapping[str, object]", raw_peer)
        peer_id = row.get("peer_id")
        if not isinstance(peer_id, str) or not peer_id:
            raise JournalIntegrityError("OTel export status peer id is invalid")
        if peer_id in peers:
            raise JournalIntegrityError(f"OTel export status repeats peer {peer_id!r}")
        peers[peer_id] = row
    return local_id, written_at, peers


def _peer_status(
    peer_id: str,
    row: Mapping[str, object],
    *,
    written_at: float,
    captured_at: float,
    max_age: float,
    max_skew: float,
) -> tuple[int, float, float]:
    """Validate one successful, caught-up, clock-measured peer row."""
    cursor = row.get("cursor")
    failures = row.get("consecutive_failures")
    if isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0:
        raise JournalIntegrityError(f"status cursor is invalid for peer {peer_id!r}")
    if failures != 0:
        raise JournalIntegrityError(f"peer {peer_id!r} has a non-zero sync failure streak")
    if row.get("caught_up") is not True:
        raise JournalIntegrityError(f"peer {peer_id!r} did not complete a caught-up drain")
    skew = _status_number(row.get("clock_skew_seconds"), f"clock skew for peer {peer_id!r}")
    if abs(skew) > max_skew:
        raise JournalIntegrityError(
            f"peer {peer_id!r} clock skew {skew:+.6f}s exceeds {max_skew:.6f}s"
        )
    last_success = _status_number(row.get("last_success_at"), f"last success for peer {peer_id!r}")
    if last_success > written_at:
        raise JournalIntegrityError(f"peer {peer_id!r} success timestamp follows status write")
    _fresh_age(captured_at, last_success, max_age, f"peer {peer_id!r} success")
    return cursor, skew, last_success


def _fresh_age(now: float, then: float, limit: float, label: str) -> None:
    """Refuse future or older-than-limit timestamps."""
    age = now - then
    if age < 0:
        raise JournalIntegrityError(f"{label} timestamp is in the future")
    if age > limit:
        raise JournalIntegrityError(f"{label} is stale by {age:.3f}s (limit {limit:.3f}s)")


def _node_limit(value: int | None) -> int:
    """Validate and normalise the graph event ceiling."""
    if value is None:
        return 0
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("maximum OTel graph nodes must be zero or a positive integer")
    return value


def _finite_nonnegative(value: float, label: str) -> float:
    """Return one finite non-negative caller bound."""
    number = _finite_number(value, label)
    if number < 0:
        raise ValueError(f"{label} must be non-negative")
    return number


def _finite_number(value: object, label: str) -> float:
    """Return a finite non-boolean numeric value or raise ``ValueError``."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{label} must be a finite number")
    try:
        number = float(value)
    except OverflowError:
        raise ValueError(f"{label} must be a finite number") from None
    if not math.isfinite(number):
        raise ValueError(f"{label} must be a finite number")
    return number


def _status_number(value: object, label: str) -> float:
    """Translate numeric validation failures into journal integrity failures."""
    try:
        return _finite_number(value, label)
    except ValueError as exc:
        raise JournalIntegrityError(str(exc)) from None
