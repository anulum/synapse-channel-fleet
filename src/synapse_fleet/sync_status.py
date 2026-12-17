# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — sync status surface
"""Operator-facing status of the sync daemon.

The daemon writes one JSON snapshot atomically after every cycle;
``synapse-fleet sync status`` reads it one-shot (the ``--json`` contract
mirrors ``synapse status`` in the core). Timestamps are wall-clock UNIX
seconds assigned by the daemon's injected clock.
"""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    atomic_replace_bytes_at,
    ensure_owner_directory,
    open_owner_directory_nofollow,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_filesystem import stat_at
from synapse_fleet.json_bounds import bounded_json_text, check_json_value_depth
from synapse_fleet.safe_input_files import (
    InputReplacedError,
    UnsafeInputFileError,
    read_owner_only_file_at,
)
from synapse_fleet.wire_compatibility import WireCompatibility

STATUS_FILE_NAME = "status.json"
_REPLACEMENT_ATTEMPTS = 8
"""Reads of one snapshot name before a replacement is reported to the operator."""

MAX_STATUS_BYTES = 1_048_576
"""Maximum encoded bytes accepted for one daemon status snapshot."""

MAX_STATUS_PEERS = 4_096
"""Maximum peer rows accepted from one daemon status snapshot."""


class _DuplicateStatusField(ValueError):
    """Signal one repeated field while decoding strict status JSON."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build one JSON object while refusing duplicate field names."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateStatusField(key)
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    """Reject non-finite JSON constants not admitted by RFC 8259."""
    raise ValueError(f"non-finite constant {value!r}")


def _validate_status_document(document: object) -> dict[str, object]:
    """Validate the stable root and peer fields consumed by Fleet commands."""
    if not isinstance(document, dict):
        raise JournalIntegrityError("sync status snapshot must contain a JSON object")
    root = cast("dict[str, object]", document)
    local_id = root.get("local_id")
    written_at = root.get("written_at")
    peers = root.get("peers")
    if not isinstance(local_id, str) or not local_id:
        raise JournalIntegrityError("sync status snapshot has no valid local_id")
    if (
        isinstance(written_at, bool)
        or not isinstance(written_at, int | float)
        or not math.isfinite(written_at)
    ):
        raise JournalIntegrityError("sync status snapshot has no finite written_at")
    if not isinstance(peers, list):
        raise JournalIntegrityError("sync status snapshot has no peer array")
    if len(peers) > MAX_STATUS_PEERS:
        raise JournalIntegrityError(
            f"sync status snapshot exceeds the {MAX_STATUS_PEERS}-peer safety bound"
        )
    if "export_error" in root:
        export_error = root["export_error"]
        if export_error is not None and not isinstance(export_error, str):
            raise JournalIntegrityError("sync status export_error is invalid")
    if "writer_generation" in root:
        generation = root["writer_generation"]
        if not isinstance(generation, dict) or set(generation) != {
            "version",
            "device",
            "inode",
            "marker",
        }:
            raise JournalIntegrityError("sync status writer generation is invalid")
        if generation["version"] != 1 or isinstance(generation["version"], bool):
            raise JournalIntegrityError("sync status writer generation version is invalid")
        for field_name in ("device", "inode"):
            value = generation[field_name]
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise JournalIntegrityError(
                    f"sync status writer generation {field_name} is invalid"
                )
        marker = generation["marker"]
        if (
            not isinstance(marker, str)
            or len(marker) != 32
            or any(character not in "0123456789abcdef" for character in marker)
        ):
            raise JournalIntegrityError("sync status writer generation marker is invalid")
    peer_ids: set[str] = set()
    for index, value in enumerate(peers):
        if not isinstance(value, dict):
            raise JournalIntegrityError(f"sync status peer {index} must be an object")
        peer = cast("dict[str, object]", value)
        peer_id = peer.get("peer_id")
        cursor = peer.get("cursor")
        failures = peer.get("consecutive_failures")
        last_error = peer.get("last_error")
        if not isinstance(peer_id, str) or not peer_id:
            raise JournalIntegrityError(f"sync status peer {index} has no valid peer_id")
        if peer_id in peer_ids:
            raise JournalIntegrityError(f"sync status repeats peer {peer_id!r}")
        peer_ids.add(peer_id)
        if isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0:
            raise JournalIntegrityError(f"sync status peer {peer_id!r} has an invalid cursor")
        if isinstance(failures, bool) or not isinstance(failures, int) or failures < 0:
            raise JournalIntegrityError(
                f"sync status peer {peer_id!r} has an invalid failure count"
            )
        if last_error is not None and not isinstance(last_error, str):
            raise JournalIntegrityError(f"sync status peer {peer_id!r} has an invalid last_error")
        earlier = peer.get("earlier_failures", 0)
        if isinstance(earlier, bool) or not isinstance(earlier, int) or earlier < 0:
            raise JournalIntegrityError(
                f"sync status peer {peer_id!r} has an invalid earlier failure count"
            )
    return root


@dataclass(frozen=True)
class PeerSyncStatus:
    """Sync state of one peer link.

    Attributes
    ----------
    peer_id : str
        Peer identifier.
    cursor : int
        Highest mirrored ``seq``.
    last_success_at : float | None, default=None
        Wall-clock time of the last successful poll, meaning a drain that
        completed at least one page (an empty page included); ``None`` before
        the first success. A drain whose wall-time budget expired before any
        page completed is a failure and leaves this value untouched.
    consecutive_failures : int, default=0
        Failed polls since the last success, counting transport errors and
        no-response drains alike.
    earlier_failures : int, default=0
        Failed polls before the current run of failures: those a later success
        ended, and those a daemon restart ended. Never cleared, so an outage
        stays visible as history after the peer recovers. A snapshot written
        before this field existed reads as zero.
    last_error : str | None, default=None
        Bounded reason of the most recent failure, cleared on success. A
        no-response drain reads ``no peer response within <budget>s
        (wall_time)``.
    next_attempt_at : float | None, default=None
        Earliest wall-clock time of the next poll after either success or
        failure. ``None`` only before the first attempt.
    clock_skew_seconds : float | None, default=None
        Local-minus-peer clock skew in seconds, measured from the peer's
        welcome timestamp at the most recent successful poll (positive
        means the local clock is ahead). ``None`` before the first
        measurement or when the peer advertises no usable timestamp; a
        failed poll keeps the last measured value, like
        ``last_success_at``.
    wire_compatibility : WireCompatibility | None, default=None
        Core's last successful wire negotiation with this peer, including
        its observation time. A failed poll preserves the prior observation.
    caught_up : bool | None, default=None
        Whether the last completed drain saw a short page. ``False`` includes
        budget-limited partial success and failed attempts; ``None`` means no
        attempt has completed.
    budget_exhausted_reason : str | None, default=None
        ``pages``, ``events``, or ``wall_time`` when the last attempt stopped
        as a resumable partial success, or ``wall_time`` when it failed
        without completing a page; ``None`` after a caught-up drain or a
        transport error.
    last_cycle_pages : int, default=0
        Completed pages in the last drain; zero after a no-response failure.
    last_cycle_events : int, default=0
        Newly journalled events in the last drain; zero after a no-response
        failure.
    last_cycle_elapsed_seconds : float | None, default=None
        Elapsed duration of the last drain, including a no-response drain;
        ``None`` after a transport error or before the first attempt.
    """

    peer_id: str
    cursor: int
    last_success_at: float | None = None
    consecutive_failures: int = 0
    earlier_failures: int = 0
    last_error: str | None = None
    next_attempt_at: float | None = None
    clock_skew_seconds: float | None = None
    wire_compatibility: WireCompatibility | None = None
    caught_up: bool | None = None
    budget_exhausted_reason: str | None = None
    last_cycle_pages: int = 0
    last_cycle_events: int = 0
    last_cycle_elapsed_seconds: float | None = None


@dataclass(frozen=True)
class SyncStatus:
    """Snapshot of the whole daemon.

    Attributes
    ----------
    local_id : str
        Identity the daemon presents to peers.
    written_at : float
        Wall-clock time of the snapshot.
    peers : list[PeerSyncStatus], default=field(default_factory=list)
        Per-peer states, peer order.
    writer_generation : tuple[int, int, str] | None, default=None
        The active writer's state-root device, inode and correlation marker,
        or ``None`` when no writer lease is held.
    export_error : str | None, default=None
        The bounded advisory error of the latest observed-state export, or
        ``None`` when it succeeded or none ran.
    """

    local_id: str
    written_at: float
    peers: list[PeerSyncStatus] = field(default_factory=list)
    writer_generation: tuple[int, int, str] | None = None
    export_error: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Return the JSON-shaped snapshot.

        Returns
        -------
        dict[str, object]
            Stable mapping for serialisation.
        """
        document: dict[str, object] = {
            "local_id": self.local_id,
            "written_at": self.written_at,
            "peers": [
                {
                    "peer_id": peer.peer_id,
                    "cursor": peer.cursor,
                    "last_success_at": peer.last_success_at,
                    "consecutive_failures": peer.consecutive_failures,
                    "earlier_failures": peer.earlier_failures,
                    "last_error": peer.last_error,
                    "next_attempt_at": peer.next_attempt_at,
                    "clock_skew_seconds": peer.clock_skew_seconds,
                    "wire_compatibility": (
                        peer.wire_compatibility.to_dict()
                        if peer.wire_compatibility is not None
                        else None
                    ),
                    "caught_up": peer.caught_up,
                    "budget_exhausted_reason": peer.budget_exhausted_reason,
                    "last_cycle_pages": peer.last_cycle_pages,
                    "last_cycle_events": peer.last_cycle_events,
                    "last_cycle_elapsed_seconds": peer.last_cycle_elapsed_seconds,
                }
                for peer in self.peers
            ],
        }
        if self.writer_generation is not None:
            device, inode, marker = self.writer_generation
            document["writer_generation"] = {
                "version": 1,
                "device": device,
                "inode": inode,
                "marker": marker,
            }
        if self.export_error is not None:
            document["export_error"] = self.export_error
        return document


def _encode_status(status: SyncStatus) -> bytes:
    """Encode one bounded strict status document before publication."""
    try:
        document = status.to_dict()
        check_json_value_depth(document)
        payload = (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    except (RecursionError, TypeError, ValueError):
        raise JournalIntegrityError("cannot encode sync status snapshot") from None
    if len(payload) > MAX_STATUS_BYTES:
        raise JournalIntegrityError(
            f"sync status snapshot exceeds the {MAX_STATUS_BYTES}-byte safety bound"
        )
    return payload


def write_status_at(state_descriptor: int, status: SyncStatus) -> None:
    """Write daemon status inside one already retained state-root generation."""
    atomic_replace_bytes_at(
        state_descriptor,
        STATUS_FILE_NAME,
        _encode_status(status),
        label="sync status snapshot",
        allow_open_readers=True,
    )


def write_status(state_dir: str | Path, status: SyncStatus) -> Path:
    """Atomically write the snapshot into the state directory.

    Parameters
    ----------
    state_dir : str | Path
        Daemon state directory.
    status : SyncStatus
        Snapshot to persist.

    Returns
    -------
    Path
        Location of the written file.
    """
    root = Path(state_dir)
    path = root / STATUS_FILE_NAME
    payload = _encode_status(status)
    ensure_owner_directory(root, label="Fleet status directory")
    atomic_replace_bytes(path, payload, label="sync status snapshot", allow_open_readers=True)
    return path


def read_status(state_dir: str | Path) -> dict[str, object] | None:
    """Read the last written snapshot, if any.

    Parameters
    ----------
    state_dir : str | Path
        Daemon state directory.

    Returns
    -------
    dict[str, object] | None
        Parsed snapshot, or ``None`` when the daemon has not written one.
    """
    root = Path(state_dir)
    directory_descriptor = open_owner_directory_nofollow(
        root,
        label="Fleet status directory",
        missing_ok=True,
    )
    if directory_descriptor is None:
        return None
    try:
        return read_status_at(directory_descriptor)
    finally:
        os.close(directory_descriptor)


def _read_status_once(state_descriptor: int) -> dict[str, object] | None:
    """Read one snapshot, or raise when the held inode was already replaced."""
    try:
        stat_at(state_descriptor, STATUS_FILE_NAME, allow_replacement=True)
        raw = read_owner_only_file_at(
            state_descriptor,
            STATUS_FILE_NAME,
            label="sync status snapshot",
            max_bytes=MAX_STATUS_BYTES,
            expected_posix_mode=0o600,
            require_single_link=True,
            allow_replacement=True,
        )
    except InputReplacedError:
        raise
    except FileNotFoundError:
        return None
    except OSError:
        raise JournalIntegrityError("sync status snapshot is unavailable") from None
    except UnsafeInputFileError as exc:
        raise JournalIntegrityError(f"sync status snapshot is invalid: {exc}") from None
    try:
        document = json.loads(
            bounded_json_text(raw.decode("utf-8")),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except _DuplicateStatusField as exc:
        raise JournalIntegrityError(f"sync status snapshot repeats field {str(exc)!r}") from None
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
        raise JournalIntegrityError("sync status snapshot is invalid") from None
    return _validate_status_document(document)


def read_status_at(state_descriptor: int) -> dict[str, object] | None:
    """Read daemon status from a held, validated state-root descriptor.

    Metadata and data reads stay relative to the same retained root on POSIX
    and Windows. Initial absence does not create state or a snapshot. A
    snapshot the daemon replaces during the read is tried again, up to
    ``_REPLACEMENT_ATTEMPTS``, and then refused. The unlinked inode is never
    returned.

    Parameters
    ----------
    state_descriptor : int
        Caller-owned descriptor for the validated state-root generation.

    Returns
    -------
    dict[str, object] | None
        Validated status document, or ``None`` before the first snapshot.

    Raises
    ------
    JournalIntegrityError
        Metadata, owner custody, data bounds or the status schema are invalid,
        or every attempt found a replacement in progress.
    """
    error = InputReplacedError("sync status snapshot was replaced while it was being read")
    for _attempt in range(_REPLACEMENT_ATTEMPTS):
        try:
            return _read_status_once(state_descriptor)
        except InputReplacedError as exc:
            error = exc
    raise JournalIntegrityError(f"sync status snapshot is invalid: {error}") from None
