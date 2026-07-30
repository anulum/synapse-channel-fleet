# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — immutable journal segment storage
"""Seal, enumerate, and verify per-peer JSONL segments plus the active suffix."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from synapse_channel.core.persistence import StoredEvent

from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    durable_rename,
    ensure_owner_directory,
    open_owner_directory_nofollow,
    seal_read_only,
)
from synapse_fleet.journal_codec import JournalIntegrityError, decode_journal
from synapse_fleet.journal_manifest import SegmentManifest, SegmentRecord, decode_manifest
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_storage import MAX_ACTIVE_JOURNAL_BYTES, read_journal
from synapse_fleet.safe_input_files import (
    UnsafeInputFileError,
    read_owner_only_file_at,
    read_owner_only_file_nofollow,
)

MANIFEST_FILE_NAME = "manifest.json"
"""Checksum-chain manifest filename inside one peer segment directory."""

MAX_SEGMENT_MANIFEST_BYTES = 8 * 1024 * 1024
"""Maximum accepted checksum-chain manifest representation."""

MAX_SEALED_SEGMENT_BYTES = MAX_ACTIVE_JOURNAL_BYTES
"""Maximum retained segment size admitted by the current storage policy."""


@dataclass(frozen=True)
class SegmentState:
    """Verified retained segment chain and mutable active suffix.

    Parameters
    ----------
    manifest : SegmentManifest
        Ordered sealed-segment metadata and pruned-prefix anchor.
    sealed_events : tuple[StoredEvent, ...]
        Strict events read from retained immutable segments.
    active_events : tuple[StoredEvent, ...]
        Strict events read from the bounded mutable JSONL suffix.
    active_data : bytes
        Exact active suffix bytes, retained for a possible seal.
    retained_bytes : int
        Bytes occupied by the manifest, retained segments, and active suffix.
    oldest_event_at : float | None
        Timestamp of the oldest retained raw event.
    """

    manifest: SegmentManifest
    sealed_events: tuple[StoredEvent, ...]
    active_events: tuple[StoredEvent, ...]
    active_data: bytes
    retained_bytes: int
    oldest_event_at: float | None

    @property
    def events(self) -> tuple[StoredEvent, ...]:
        """Return all retained raw events in peer sequence order."""
        return self.sealed_events + self.active_events

    @property
    def tail(self) -> int:
        """Return the highest durable sequence represented by this state."""
        if self.active_events:
            return self.active_events[-1].seq
        return self.manifest.sealed_last_seq


def _read_owned_bytes(
    path: Path,
    *,
    label: str,
    expected_mode: int,
    max_bytes: int,
) -> bytes:
    """Read one bounded single-link owner file through a held descriptor."""
    try:
        return read_owner_only_file_nofollow(
            path,
            label=label,
            max_bytes=max_bytes,
            expected_posix_mode=expected_mode,
            require_single_link=True,
        )
    except UnsafeInputFileError as exc:
        raise JournalIntegrityError(f"{label} is unreadable: {exc}") from exc


def _open_segment_directory(segment_dir: Path, *, peer_id: str) -> int | None:
    """Open the peer segment directory through a complete no-follow traversal."""
    return open_owner_directory_nofollow(
        segment_dir,
        label=f"segment directory for {peer_id!r}",
        missing_ok=True,
    )


def read_manifest(segment_dir: Path, peer_id: str) -> tuple[SegmentManifest, bytes]:
    """Read one owner-only manifest or return a new empty chain.

    Parameters
    ----------
    segment_dir : Path
        Peer segment directory.
    peer_id : str
        Peer expected in the manifest body.

    Returns
    -------
    tuple[SegmentManifest, bytes]
        Verified manifest and its exact persisted representation. Before the
        first seal, the representation is empty.

    Raises
    ------
    JournalIntegrityError
        If the manifest is unreadable, has the wrong mode, or fails decoding.
    """
    directory_descriptor = _open_segment_directory(segment_dir, peer_id=peer_id)
    if directory_descriptor is None:
        return SegmentManifest(peer_id=peer_id), b""
    try:
        os.stat(MANIFEST_FILE_NAME, dir_fd=directory_descriptor, follow_symlinks=False)
        raw = read_owner_only_file_at(
            directory_descriptor,
            MANIFEST_FILE_NAME,
            label=f"segment manifest for {peer_id!r}",
            max_bytes=MAX_SEGMENT_MANIFEST_BYTES,
            expected_posix_mode=0o600,
            require_single_link=True,
        )
    except FileNotFoundError:
        return SegmentManifest(peer_id=peer_id), b""
    except UnsafeInputFileError as exc:
        raise JournalIntegrityError(
            f"segment manifest for {peer_id!r} is unreadable: {exc}"
        ) from exc
    except OSError as exc:
        raise JournalIntegrityError(
            f"segment manifest for {peer_id!r} is unreadable: {exc}"
        ) from exc
    finally:
        os.close(directory_descriptor)
    return decode_manifest(raw, peer_id), raw


def write_manifest(segment_dir: Path, manifest: SegmentManifest) -> None:
    """Atomically persist one verified owner-only segment manifest.

    Parameters
    ----------
    segment_dir : Path
        Peer segment directory.
    manifest : SegmentManifest
        Complete replacement manifest.
    """
    ensure_owner_directory(segment_dir, label=f"segment directory for {manifest.peer_id!r}")
    atomic_replace_bytes(
        segment_dir / MANIFEST_FILE_NAME,
        manifest.to_bytes(),
        label=f"segment manifest for {manifest.peer_id!r}",
    )


def read_segment_state(active_path: Path, segment_dir: Path, peer_id: str) -> SegmentState:
    """Strictly verify retained immutable segments and the active suffix.

    Parameters
    ----------
    active_path : Path
        Mutable ``journal/<peer>.jsonl`` compatibility path.
    segment_dir : Path
        Immutable segment directory for the peer.
    peer_id : str
        Peer named in bounded errors and the manifest.

    Returns
    -------
    SegmentState
        Verified chain, events, disk bytes, and oldest retained timestamp.

    Raises
    ------
    JournalIntegrityError
        If manifest, file set, modes, checksums, ranges, or event ordering is
        invalid. Missing files and unlisted files fail closed.
    """
    manifest, manifest_data = read_manifest(segment_dir, peer_id)
    expected_names = {record.filename for record in manifest.segments}
    directory_descriptor = _open_segment_directory(segment_dir, peer_id=peer_id)
    if directory_descriptor is not None:
        try:
            actual_names = {
                name for name in os.listdir(directory_descriptor) if name != MANIFEST_FILE_NAME
            }
        except OSError as exc:
            raise JournalIntegrityError(
                f"segment directory for {peer_id!r} is unreadable: {exc}"
            ) from exc
        finally:
            os.close(directory_descriptor)
        extras = actual_names - expected_names
        missing = expected_names - actual_names
        if extras:
            names = ", ".join(sorted(extras))
            raise JournalIntegrityError(
                f"segment directory for {peer_id!r} has unlisted entries: {names}"
            )
        if missing:
            raise JournalIntegrityError(
                f"segment directory for {peer_id!r} is missing: {', '.join(sorted(missing))}"
            )

    sealed_events: list[StoredEvent] = []
    previous_last = manifest.base_last_seq
    retained_bytes = len(manifest_data)
    for record in manifest.segments:
        path = segment_dir / record.filename
        data = _read_owned_bytes(
            path,
            label=f"sealed segment {record.filename!r}",
            expected_mode=0o400,
            max_bytes=MAX_SEALED_SEGMENT_BYTES,
        )
        retained_bytes += len(data)
        if len(data) != record.byte_count:
            raise JournalIntegrityError(f"sealed segment {record.filename!r} byte count changed")
        if hashlib.sha256(data).hexdigest() != record.sha256:
            raise JournalIntegrityError(f"sealed segment {record.filename!r} checksum changed")
        events = decode_journal(peer_id, data)
        if (
            len(events) != record.event_count
            or not events
            or events[0].seq != record.first_seq
            or events[-1].seq != record.last_seq
        ):
            raise JournalIntegrityError(f"sealed segment {record.filename!r} metadata disagrees")
        sealed_events.extend(events)
        previous_last = events[-1].seq

    active_data = read_journal(active_path, peer_id)
    retained_bytes += len(active_data)
    active_events = decode_journal(peer_id, active_data)
    if active_events and active_events[0].seq <= previous_last:
        raise JournalIntegrityError(f"active journal for {peer_id!r} overlaps sealed segments")
    all_events = (*sealed_events, *active_events)
    oldest_event_at = all_events[0].ts if all_events else None
    return SegmentState(
        manifest=manifest,
        sealed_events=tuple(sealed_events),
        active_events=tuple(active_events),
        active_data=active_data,
        retained_bytes=retained_bytes,
        oldest_event_at=oldest_event_at,
    )


def seal_active_segment(
    active_path: Path,
    segment_dir: Path,
    peer_id: str,
    policy: JournalPolicy,
    *,
    force: bool = False,
) -> SegmentState:
    """Seal a non-empty active suffix when forced or policy-bounded.

    Parameters
    ----------
    active_path, segment_dir : Path
        Mutable JSONL path and immutable peer segment directory.
    peer_id : str
        Peer journal key.
    policy : JournalPolicy
        Byte/event thresholds for ordinary rotation.
    force : bool
        Seal a non-empty suffix regardless of thresholds, used by checkpoint
        creation so every covered raw file is immutable.

    Returns
    -------
    SegmentState
        Verified postcondition state.

    Raises
    ------
    JournalIntegrityError
        If verification, rename, sealing, manifest replacement, or
        postcondition verification fails.
    """
    state = read_segment_state(active_path, segment_dir, peer_id)
    if not state.active_events:
        return state
    if not force and not policy.should_seal(
        byte_count=len(state.active_data),
        event_count=len(state.active_events),
    ):
        return state
    manifest = state.manifest
    record = SegmentRecord.create(
        ordinal=manifest.next_ordinal,
        first_seq=state.active_events[0].seq,
        last_seq=state.active_events[-1].seq,
        event_count=len(state.active_events),
        data=state.active_data,
        previous_chain_sha256=manifest.head_chain_sha256,
    )
    ensure_owner_directory(segment_dir, label=f"segment directory for {peer_id!r}")
    destination = segment_dir / record.filename
    durable_rename(active_path, destination, label=f"active segment for {peer_id!r}")
    seal_read_only(destination, label=f"segment {record.filename!r}")
    write_manifest(segment_dir, manifest.append(record))
    return read_segment_state(active_path, segment_dir, peer_id)
