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
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from synapse_channel.core.persistence import StoredEvent

from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    atomic_replace_bytes_at,
    durable_rename,
    durable_rename_at,
    ensure_owner_directory,
    ensure_owner_subdirectory,
    open_owner_directory_nofollow,
    open_owner_subdirectory_nofollow,
    seal_read_only,
    seal_read_only_at,
)
from synapse_fleet.journal_codec import JournalIntegrityError, decode_journal
from synapse_fleet.journal_filesystem import names_at, stat_at
from synapse_fleet.journal_manifest import SegmentManifest, SegmentRecord, decode_manifest
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_storage import (
    MAX_ACTIVE_JOURNAL_BYTES,
    read_journal,
    read_journal_at,
)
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
        if os.name == "nt":
            directory = open_owner_directory_nofollow(path.parent, label=f"{label} directory")
            if directory is None:
                raise AssertionError("required segment directory was not opened")
            try:
                return read_owner_only_file_at(
                    directory,
                    path.name,
                    label=label,
                    max_bytes=max_bytes,
                    require_single_link=True,
                    require_read_only=expected_mode == 0o400,
                )
            finally:
                os.close(directory)
        return read_owner_only_file_nofollow(
            path,
            label=label,
            max_bytes=max_bytes,
            expected_posix_mode=expected_mode,
            require_single_link=True,
            require_read_only=expected_mode == 0o400,
        )
    except OSError:
        raise JournalIntegrityError(f"{label} is unreadable") from None
    except UnsafeInputFileError as exc:
        raise JournalIntegrityError(f"{label} is unreadable: {exc}") from None


def _open_segment_directory(segment_dir: Path, *, peer_id: str) -> int | None:
    """Open the peer segment directory through a complete no-follow traversal."""
    return open_owner_directory_nofollow(
        segment_dir,
        label=f"segment directory for {peer_id!r}",
        missing_ok=True,
    )


def _read_manifest_at(
    directory_descriptor: int,
    peer_id: str,
) -> tuple[SegmentManifest, bytes]:
    """Read one manifest beneath a held peer-segment directory."""
    try:
        stat_at(directory_descriptor, MANIFEST_FILE_NAME)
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
    except OSError:
        raise JournalIntegrityError(f"segment manifest for {peer_id!r} is unreadable") from None
    except UnsafeInputFileError as exc:
        raise JournalIntegrityError(
            f"segment manifest for {peer_id!r} is unreadable: {exc}"
        ) from None
    return decode_manifest(raw, peer_id), raw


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
        return _read_manifest_at(directory_descriptor, peer_id)
    finally:
        os.close(directory_descriptor)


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


def _validate_segment_entries(
    directory_descriptor: int | None,
    manifest: SegmentManifest,
    peer_id: str,
) -> None:
    """Require the held peer directory to match its manifest exactly."""
    expected_names = {record.filename for record in manifest.segments}
    if directory_descriptor is not None:
        try:
            actual_names = {
                name for name in names_at(directory_descriptor) if name != MANIFEST_FILE_NAME
            }
        except OSError:
            raise JournalIntegrityError(
                f"segment directory for {peer_id!r} is unreadable"
            ) from None
    else:
        actual_names = set()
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


def _build_segment_state(
    manifest: SegmentManifest,
    manifest_data: bytes,
    peer_id: str,
    read_segment: Callable[[SegmentRecord], bytes],
    active_data: bytes,
) -> SegmentState:
    """Validate captured sealed and active bytes into one segment state."""
    sealed_events: list[StoredEvent] = []
    previous_last = manifest.base_last_seq
    retained_bytes = len(manifest_data)
    for record in manifest.segments:
        data = read_segment(record)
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
    directory_descriptor = _open_segment_directory(segment_dir, peer_id=peer_id)
    try:
        _validate_segment_entries(directory_descriptor, manifest, peer_id)

        def read_segment(record: SegmentRecord) -> bytes:
            return _read_owned_bytes(
                segment_dir / record.filename,
                label=f"sealed segment {record.filename!r}",
                expected_mode=0o400,
                max_bytes=MAX_SEALED_SEGMENT_BYTES,
            )

        active_data = read_journal(active_path, peer_id)
        return _build_segment_state(
            manifest,
            manifest_data,
            peer_id,
            read_segment,
            active_data,
        )
    finally:
        if directory_descriptor is not None:
            os.close(directory_descriptor)


def read_segment_state_at(state_descriptor: int, peer_id: str) -> SegmentState:
    """Read one complete peer state beneath a held validated state root."""
    journal_descriptor = open_owner_subdirectory_nofollow(
        state_descriptor,
        "journal",
        label="peer-journal directory",
    )
    if journal_descriptor is None:  # pragma: no cover - missing_ok is false
        raise AssertionError("required peer-journal directory was not opened")
    segment_root_descriptor = -1
    segment_descriptor = -1
    try:
        opened_segment_root = open_owner_subdirectory_nofollow(
            journal_descriptor,
            "segments",
            label="journal segment root",
            missing_ok=True,
        )
        if opened_segment_root is not None:
            segment_root_descriptor = opened_segment_root
            opened_segment = open_owner_subdirectory_nofollow(
                segment_root_descriptor,
                peer_id,
                label=f"segment directory for {peer_id!r}",
                missing_ok=True,
            )
            if opened_segment is not None:
                segment_descriptor = opened_segment
        if segment_descriptor >= 0:
            manifest, manifest_data = _read_manifest_at(segment_descriptor, peer_id)
            held_segment_descriptor: int | None = segment_descriptor
        else:
            manifest, manifest_data = SegmentManifest(peer_id=peer_id), b""
            held_segment_descriptor = None
        _validate_segment_entries(held_segment_descriptor, manifest, peer_id)

        def read_segment(record: SegmentRecord) -> bytes:
            """Read one sealed record through the held directory with read-only custody."""
            if held_segment_descriptor is None:  # pragma: no cover - manifest is empty
                raise AssertionError("manifest record has no segment directory")
            try:
                return read_owner_only_file_at(
                    held_segment_descriptor,
                    record.filename,
                    label=f"sealed segment {record.filename!r}",
                    max_bytes=MAX_SEALED_SEGMENT_BYTES,
                    expected_posix_mode=0o400,
                    require_single_link=True,
                    require_read_only=True,
                )
            except UnsafeInputFileError as exc:
                raise JournalIntegrityError(
                    f"sealed segment {record.filename!r} is unreadable: {exc}"
                ) from exc

        active_data = read_journal_at(journal_descriptor, f"{peer_id}.jsonl", peer_id)
        return _build_segment_state(
            manifest,
            manifest_data,
            peer_id,
            read_segment,
            active_data,
        )
    finally:
        if segment_descriptor >= 0:  # pragma: no branch - assigned together after validated opens
            os.close(segment_descriptor)
        if segment_root_descriptor >= 0:  # pragma: no branch - child of validated journal
            os.close(segment_root_descriptor)
        os.close(journal_descriptor)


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


def seal_active_segment_at(
    state_descriptor: int,
    peer_id: str,
    policy: JournalPolicy,
    *,
    force: bool = False,
) -> SegmentState:
    """Seal one active suffix beneath a held state-root generation."""
    state = read_segment_state_at(state_descriptor, peer_id)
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
    journal_descriptor = -1
    segment_root_descriptor = -1
    segment_descriptor = -1
    try:
        opened_journal = open_owner_subdirectory_nofollow(
            state_descriptor,
            "journal",
            label="peer-journal directory",
        )
        if opened_journal is None:  # pragma: no cover - missing_ok is false
            raise AssertionError("required peer-journal directory was not opened")
        journal_descriptor = opened_journal
        opened_segment_root = open_owner_subdirectory_nofollow(
            journal_descriptor,
            "segments",
            label="journal segment root",
        )
        if opened_segment_root is None:  # pragma: no cover - missing_ok is false
            raise AssertionError("required journal segment root was not opened")
        segment_root_descriptor = opened_segment_root
        segment_descriptor = ensure_owner_subdirectory(
            segment_root_descriptor,
            peer_id,
            label=f"segment directory for {peer_id!r}",
        )
        try:
            stat_at(segment_descriptor, record.filename)
        except FileNotFoundError:
            pass
        except OSError:
            raise JournalIntegrityError(
                f"cannot inspect segment destination {record.filename!r}"
            ) from None
        else:
            raise JournalIntegrityError(f"segment destination already exists: {record.filename!r}")
        durable_rename_at(
            journal_descriptor,
            f"{peer_id}.jsonl",
            segment_descriptor,
            record.filename,
            label=f"active segment for {peer_id!r}",
        )
        seal_read_only_at(
            segment_descriptor,
            record.filename,
            label=f"segment {record.filename!r}",
        )
        atomic_replace_bytes_at(
            segment_descriptor,
            MANIFEST_FILE_NAME,
            manifest.append(record).to_bytes(),
            label=f"segment manifest for {peer_id!r}",
        )
        return read_segment_state_at(state_descriptor, peer_id)
    finally:
        if segment_descriptor >= 0:  # pragma: no branch - assigned after both parent opens
            os.close(segment_descriptor)
        if segment_root_descriptor >= 0:  # pragma: no branch - required before peer child
            os.close(segment_root_descriptor)
        if journal_descriptor >= 0:
            os.close(journal_descriptor)
