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

from synapse_channel.federation_api.evidence import (
    DEFAULT_MAX_GRAPH_NODES,
    GRAPH_KINDS,
)
from synapse_channel.federation_api.models import (
    StoredEvent,
)
from synapse_channel.federation_api.receipts import (
    build_root,
)

from synapse_fleet.journal_atomic import open_owner_directory_nofollow
from synapse_fleet.journal_checkpoint import load_checkpoint_at
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_filesystem import stat_at
from synapse_fleet.journal_inspection import inspect_peer_in_root
from synapse_fleet.journal_inventory import retained_peers_at
from synapse_fleet.journal_public_view import viewed_events
from synapse_fleet.journal_retention import prune_pending_at
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_status import STATUS_FILE_NAME

DEFAULT_MAX_STATUS_AGE_SECONDS = 300.0
"""Default maximum age of the status snapshot and last successful poll."""

DEFAULT_MAX_CLOCK_SKEW_SECONDS = 5.0
"""Default absolute local-minus-peer clock skew accepted for merged order."""

MAX_STATUS_BYTES = 1024 * 1024
"""Maximum bytes read from the daemon status snapshot."""

MAX_LIVE_SNAPSHOT_ATTEMPTS = 4
"""Bounded retry ceiling when stabilizing a lease-free live snapshot."""


@dataclass(frozen=True)
class HubJournalSnapshot:
    """One verified peer log and its export evidence.

    Attributes
    ----------
    hub_id : str
        Peer hub id and journal key.
    events : tuple[StoredEvent, ...]
        Verified peer log (complete from seq 1, or retained suffix after
        ``pruned_through_seq`` when ``allow_pruned_window=True``).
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
    pruned_through_seq : int, default=0
        Highest sequence removed by explicit retention pruning, or ``0`` when
        complete history from sequence 1 is retained.
    """

    hub_id: str
    events: tuple[StoredEvent, ...]
    cursor: int
    merkle_root: str
    clock_skew_seconds: float
    status_written_at: float
    last_success_at: float
    pruned_through_seq: int = 0

    @property
    def event_count(self) -> int:
        """Return the number of retained mirrored events."""
        return len(self.events)

    @property
    def first_seq(self) -> int:
        """Return the first retained source sequence, or zero for an empty log."""
        return self.events[0].seq if self.events else 0

    @property
    def last_seq(self) -> int:
        """Return the last retained source sequence, or zero for an empty log."""
        return self.events[-1].seq if self.events else 0


@dataclass(frozen=True)
class FederatedJournalSnapshot:
    """A verified, bounded, fresh journal snapshot for several hubs.

    Attributes
    ----------
    local_id : str
        Fleet identity that produced the status evidence.
    captured_at : float
        Local clock time at verification.
    hubs : tuple[HubJournalSnapshot, ...]
        Verified hubs in sorted id order.
    graph_event_count : int
        Core causality event kinds across the union.
    """

    local_id: str
    captured_at: float
    hubs: tuple[HubJournalSnapshot, ...]
    graph_event_count: int

    @property
    def pruned_window(self) -> bool:
        """Return whether any hub in this snapshot was pruned before export."""
        return any(hub.pruned_through_seq > 0 for hub in self.hubs)

    def logs(self) -> dict[str, tuple[StoredEvent, ...]]:
        """Return the verified event mapping accepted by the pure projector."""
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
    allow_live_reader: bool = False,
    allow_pruned_window: bool = False,
) -> FederatedJournalSnapshot:
    """Load a verified multi-peer snapshot or refuse before export.

    Parameters
    ----------
    state_dir : str | Path
        Fleet daemon state directory after a completed sync cycle.
    max_nodes : int | None, default=DEFAULT_MAX_GRAPH_NODES
        Maximum Core causality events across all logs; zero or ``None`` lifts
        the bound.
    max_status_age : float, default=DEFAULT_MAX_STATUS_AGE_SECONDS
        Maximum seconds since both status write and peer success.
    max_clock_skew : float, default=DEFAULT_MAX_CLOCK_SKEW_SECONDS
        Maximum absolute local-minus-peer skew for every hub.
    clock : Callable[[], float], default=time.time
        Local UNIX clock sampled once.
    allow_live_reader : bool, default=False
        When ``True``, inspect one held state root without acquiring the
        journal writer lock so export can run beside a live sync daemon.
        Refuses active/interrupted prunes and retries boundedly if the daemon
        updates status mid-read. Defaults to ``False`` (exclusive writer lock).
    allow_pruned_window : bool, default=False
        When ``True``, accept retained suffixes whose prefix was explicitly
        pruned via checkpoint retention and record each hub's
        ``pruned_through_seq``. Defaults to ``False`` (complete unpruned logs).

    Returns
    -------
    FederatedJournalSnapshot
        Verified peer logs plus their provenance and clock evidence.

    Raises
    ------
    JournalIntegrityError
        If filesystem, status, cursor, retention, freshness, or clock evidence
        is incomplete or inconsistent.
    ValueError
        If a caller-supplied bound or option is invalid.
    """
    node_limit = _node_limit(max_nodes)
    age_limit = _finite_nonnegative(max_status_age, "maximum status age")
    skew_limit = _finite_nonnegative(max_clock_skew, "maximum clock skew")
    if not isinstance(allow_live_reader, bool):
        raise ValueError("allow_live_reader must be a boolean")
    if not isinstance(allow_pruned_window, bool):
        raise ValueError("allow_pruned_window must be a boolean")
    captured_at = _finite_number(clock(), "local export clock")
    root = Path(state_dir)
    if root.is_symlink() or not root.is_dir():
        raise JournalIntegrityError("OTel export state directory must be a real directory")

    if allow_live_reader:
        return _load_live_snapshot(
            root,
            node_limit=node_limit,
            age_limit=age_limit,
            skew_limit=skew_limit,
            captured_at=captured_at,
            allow_pruned_window=allow_pruned_window,
        )

    journal = PeerJournal(root)
    with journal.writer_lock("otel-export-snapshot"):
        with journal.writer_root() as state_descriptor:
            status_document = _load_status_at(state_descriptor)
        local_id, written_at, status_peers = _status_index(status_document)
        _fresh_age(captured_at, written_at, age_limit, "status snapshot")
        checkpoint = journal.verified_checkpoint()
        peer_ids = journal.peers()
        _check_peer_set(peer_ids, status_peers)

        snapshots: list[HubJournalSnapshot] = []
        graph_events = 0
        for peer_id in sorted(peer_ids):
            report = journal.inspect(peer_id, checkpoint=checkpoint)
            if not report.healthy:
                raise JournalIntegrityError(f"peer {peer_id!r} is not healthy: {report.detail}")
            pruned_through = _resolve_pruned_through(
                peer_id, report.base_last_seq, allow_pruned_window=allow_pruned_window
            )
            events = tuple(journal.read_events(peer_id))
            hub_snapshot, hub_graph_events = _build_hub_snapshot(
                peer_id=peer_id,
                events=events,
                journal_cursor=journal.cursor(peer_id),
                pruned_through=pruned_through,
                peer_status=status_peers[peer_id],
                written_at=written_at,
                captured_at=captured_at,
                age_limit=age_limit,
                skew_limit=skew_limit,
            )
            graph_events += hub_graph_events
            if node_limit and graph_events > node_limit:
                raise JournalIntegrityError(
                    f"federated OTel graph exceeds the {node_limit}-event safety bound"
                )
            snapshots.append(hub_snapshot)
        journal.check_writer_attached()

    return FederatedJournalSnapshot(
        local_id=local_id,
        captured_at=captured_at,
        hubs=tuple(snapshots),
        graph_event_count=graph_events,
    )


def _load_live_snapshot(
    root: Path,
    *,
    node_limit: int,
    age_limit: float,
    skew_limit: float,
    captured_at: float,
    allow_pruned_window: bool,
) -> FederatedJournalSnapshot:
    """Capture a consistent lease-free snapshot beneath one held owner root."""
    state_descriptor = open_owner_directory_nofollow(
        root, label="OTel export state directory", missing_ok=False
    )
    if state_descriptor is None:
        raise JournalIntegrityError("OTel export state directory is unavailable")
    try:
        for _attempt in range(MAX_LIVE_SNAPSHOT_ATTEMPTS):
            before_raw = _load_status_raw_at(state_descriptor)
            status_document = _decode_status(before_raw)
            local_id, written_at, status_peers = _status_index(status_document)
            _fresh_age(captured_at, written_at, age_limit, "status snapshot")
            try:
                peer_ids = retained_peers_at(state_descriptor)
            except ValueError:
                raise JournalIntegrityError(
                    "retained peer inventory has an invalid identifier"
                ) from None
            _check_peer_set(peer_ids, status_peers)
            pending = [peer for peer in peer_ids if prune_pending_at(state_descriptor, peer)]
            if pending:
                raise JournalIntegrityError(
                    "an interrupted or active prune prevents live OTel export for "
                    + ", ".join(pending)
                )
            checkpoint = load_checkpoint_at(state_descriptor)
            snapshots: list[HubJournalSnapshot] = []
            graph_events = 0
            retry_due_to_concurrent_write = False
            for peer_id in sorted(peer_ids):
                report, raw_events = inspect_peer_in_root(state_descriptor, peer_id, checkpoint)
                if not report.healthy or report.cursor is None:
                    if _status_changed_at(state_descriptor, before_raw):
                        retry_due_to_concurrent_write = True
                        break
                    raise JournalIntegrityError(f"peer {peer_id!r} is not healthy: {report.detail}")
                pruned_through = _resolve_pruned_through(
                    peer_id, report.base_last_seq, allow_pruned_window=allow_pruned_window
                )
                try:
                    hub_snapshot, hub_graph_events = _build_hub_snapshot(
                        peer_id=peer_id,
                        events=tuple(raw_events),
                        journal_cursor=report.cursor,
                        pruned_through=pruned_through,
                        peer_status=status_peers[peer_id],
                        written_at=written_at,
                        captured_at=captured_at,
                        age_limit=age_limit,
                        skew_limit=skew_limit,
                    )
                except JournalIntegrityError:
                    if _status_changed_at(state_descriptor, before_raw):
                        retry_due_to_concurrent_write = True
                        break
                    raise
                graph_events += hub_graph_events
                if node_limit and graph_events > node_limit:
                    raise JournalIntegrityError(
                        f"federated OTel graph exceeds the {node_limit}-event safety bound"
                    )
                snapshots.append(hub_snapshot)
            if retry_due_to_concurrent_write:
                continue
            if _status_changed_at(state_descriptor, before_raw):
                continue
            return FederatedJournalSnapshot(
                local_id=local_id,
                captured_at=captured_at,
                hubs=tuple(snapshots),
                graph_event_count=graph_events,
            )
        raise JournalIntegrityError(
            "live OTel snapshot changed concurrently across bounded verification attempts"
        )
    finally:
        os.close(state_descriptor)


def _status_changed_at(state_descriptor: int, expected_raw: bytes) -> bool:
    """Return whether ``status.json`` beneath ``state_descriptor`` no longer matches."""
    try:
        return _load_status_raw_at(state_descriptor) != expected_raw
    except JournalIntegrityError:
        return True


def _check_peer_set(
    peer_ids: list[str],
    status_peers: Mapping[str, Mapping[str, object]],
) -> None:
    """Ensure at least two peers exist and status matches durable peer journals."""
    if len(peer_ids) < 2:
        raise JournalIntegrityError("federated OTel export requires at least two peer journals")
    if set(peer_ids) != status_peers.keys():
        raise JournalIntegrityError("status peers do not exactly match durable peer journals")


def _resolve_pruned_through(
    peer_id: str,
    base_last_seq: int | None,
    *,
    allow_pruned_window: bool,
) -> int:
    """Enforce retention policy and return the verified pruned sequence horizon."""
    pruned_through = 0 if base_last_seq is None else base_last_seq
    if pruned_through != 0 and not allow_pruned_window:
        raise JournalIntegrityError(
            f"peer {peer_id!r} history was pruned through seq {pruned_through}"
        )
    return pruned_through


def _build_hub_snapshot(
    *,
    peer_id: str,
    events: tuple[StoredEvent, ...],
    journal_cursor: int,
    pruned_through: int,
    peer_status: Mapping[str, object],
    written_at: float,
    captured_at: float,
    age_limit: float,
    skew_limit: float,
) -> tuple[HubJournalSnapshot, int]:
    """Validate one peer's status, tail continuity, and Merkle commitment.

    Only the public view of the peer's rows is kept and committed, so a row an
    older Fleet journalled raw exports no private field, and the commitment is
    built over the same view as the mirror root ``synapse-fleet journal merkle``
    signs.
    """
    events = tuple(viewed_events(events))
    cursor, skew, last_success = _peer_status(
        peer_id,
        peer_status,
        written_at=written_at,
        captured_at=captured_at,
        max_age=age_limit,
        max_skew=skew_limit,
    )
    expected_tail = events[-1].seq if events else pruned_through
    if cursor != journal_cursor or cursor != expected_tail:
        raise JournalIntegrityError(
            f"status, cursor, and journal tail disagree for peer {peer_id!r}"
        )
    if events and events[0].seq != pruned_through + 1:
        raise JournalIntegrityError(
            f"retained suffix start disagrees with pruned horizon for peer {peer_id!r}"
        )
    hub_graph_events = sum(event.kind in GRAPH_KINDS for event in events)
    commitment = build_root(events)
    return (
        HubJournalSnapshot(
            hub_id=peer_id,
            events=events,
            cursor=cursor,
            merkle_root=commitment.root,
            clock_skew_seconds=skew,
            status_written_at=written_at,
            last_success_at=last_success,
            pruned_through_seq=pruned_through,
        ),
        hub_graph_events,
    )


def _load_status_raw_at(state_descriptor: int) -> bytes:
    """Read strict raw status bytes beneath a pinned state root."""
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
    return _read_stable_status(Path(STATUS_FILE_NAME), state_descriptor=state_descriptor)


def _load_status_at(state_descriptor: int) -> Mapping[str, object]:
    """Read strict status beneath the writer's pinned state root."""
    return _decode_status(_load_status_raw_at(state_descriptor))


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
