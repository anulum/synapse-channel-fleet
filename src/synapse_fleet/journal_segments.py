# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — immutable journal segment storage
"""Seal, enumerate, and verify per-peer JSONL segments plus the active suffix."""

from __future__ import annotations

import contextlib
import hashlib
import os
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from synapse_channel.federation_api.models import (
    JournalInstance,
    StoredEvent,
)

from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    atomic_replace_bytes_at,
    durable_rename,
    durable_rename_at,
    durable_unlink,
    durable_unlink_at,
    ensure_owner_directory,
    ensure_owner_subdirectory,
    open_owner_directory_nofollow,
    open_owner_subdirectory_nofollow,
    seal_read_only,
    seal_read_only_at,
)
from synapse_fleet.journal_codec import JournalIntegrityError, decode_journal
from synapse_fleet.journal_directories import require_owner_directory, require_owner_subdirectory
from synapse_fleet.journal_filesystem import names_at, stat_at
from synapse_fleet.journal_manifest import SegmentManifest, SegmentRecord, decode_manifest
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_seal_plan import (
    SEAL_PLAN_FILE_NAME,
    SealPlan,
    seal_plan_path,
    write_seal_plan,
    write_seal_plan_at,
)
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
            directory = require_owner_directory(path.parent, label=f"{label} directory")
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


def read_manifest_at(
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


_read_manifest_at = read_manifest_at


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
    sealed: Iterable[tuple[SegmentRecord, bytes]],
    active_data: bytes,
) -> SegmentState:
    """Validate captured sealed and active bytes into one segment state.

    ``sealed`` yields each manifest record with its bytes in manifest order; it
    is consumed lazily, so a record is read only after the previous one passed.
    """
    sealed_events: list[StoredEvent] = []
    previous_last = manifest.base_last_seq
    retained_bytes = len(manifest_data)
    for record, data in sealed:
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
        sealed = (
            (
                record,
                _read_owned_bytes(
                    segment_dir / record.filename,
                    label=f"sealed segment {record.filename!r}",
                    expected_mode=0o400,
                    max_bytes=MAX_SEALED_SEGMENT_BYTES,
                ),
            )
            for record in manifest.segments
        )
        active_data = read_journal(active_path, peer_id)
        return _build_segment_state(
            manifest,
            manifest_data,
            peer_id,
            sealed,
            active_data,
        )
    finally:
        if directory_descriptor is not None:
            os.close(directory_descriptor)


def _sealed_segments_at(
    directory_descriptor: int, manifest: SegmentManifest
) -> Iterator[tuple[SegmentRecord, bytes]]:
    """Yield each sealed record with its bytes, read through the held directory."""
    for record in manifest.segments:
        try:
            data = read_owner_only_file_at(
                directory_descriptor,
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
        yield record, data


def read_segment_state_at(state_descriptor: int, peer_id: str) -> SegmentState:
    """Read one complete peer state beneath a held validated state root."""
    with contextlib.ExitStack() as custody:
        journal_descriptor = require_owner_subdirectory(
            state_descriptor,
            "journal",
            label="peer-journal directory",
        )
        custody.callback(os.close, journal_descriptor)
        segment_descriptor: int | None = None
        segment_root_descriptor = open_owner_subdirectory_nofollow(
            journal_descriptor,
            "segments",
            label="journal segment root",
            missing_ok=True,
        )
        if segment_root_descriptor is not None:
            custody.callback(os.close, segment_root_descriptor)
            segment_descriptor = open_owner_subdirectory_nofollow(
                segment_root_descriptor,
                peer_id,
                label=f"segment directory for {peer_id!r}",
                missing_ok=True,
            )
            if segment_descriptor is not None:
                custody.callback(os.close, segment_descriptor)
        sealed: Iterable[tuple[SegmentRecord, bytes]]
        if segment_descriptor is None:
            manifest, manifest_data = SegmentManifest(peer_id=peer_id), b""
            sealed = ()
        else:
            manifest, manifest_data = _read_manifest_at(segment_descriptor, peer_id)
            sealed = _sealed_segments_at(segment_descriptor, manifest)
        _validate_segment_entries(segment_descriptor, manifest, peer_id)
        active_data = read_journal_at(journal_descriptor, f"{peer_id}.jsonl", peer_id)
        return _build_segment_state(manifest, manifest_data, peer_id, sealed, active_data)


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
    source_manifest, source_data = read_manifest(segment_dir, peer_id)
    if source_manifest != manifest:
        raise JournalIntegrityError(f"journal seal source changed for {peer_id!r}")
    target = manifest.append(record)
    target_data = target.to_bytes()
    plan = SealPlan.create(
        peer_id=peer_id,
        source_manifest=source_data,
        target_manifest=target_data,
        record=record,
    )
    write_seal_plan(segment_dir, plan)
    destination = segment_dir / record.filename
    durable_rename(active_path, destination, label=f"active segment for {peer_id!r}")
    seal_read_only(destination, label=f"segment {record.filename!r}")
    write_manifest(segment_dir, target)
    durable_unlink(seal_plan_path(segment_dir), label=f"seal plan for {peer_id!r}")
    return read_segment_state(active_path, segment_dir, peer_id)


def bind_journal_instance_at(
    state_descriptor: int,
    peer_id: str,
    observed: JournalInstance | None,
) -> JournalInstance | None:
    """Apply the binding rule to one peer's manifest beneath a held state root.

    The first instance a peer reports is persisted in its manifest (an empty
    one when no segment is sealed yet) before the caller appends any event or
    moves the cursor, so a peer is pinned from its first completed fetch.

    Parameters
    ----------
    state_descriptor : int
        Open owner-validated state root directory descriptor.
    peer_id : str
        Mirrored peer.
    observed : JournalInstance or None
        Instance the peer reported on its latest completed fetch.

    Returns
    -------
    JournalInstance or None
        The instance the peer is bound to after this call.

    Raises
    ------
    JournalIntegrityError
        If the peer is bound and reports another instance or none, or the
        manifest cannot be read or persisted. Nothing is written then.
    """
    with contextlib.ExitStack() as custody:
        journal_descriptor = require_owner_subdirectory(
            state_descriptor,
            "journal",
            label="peer-journal directory",
        )
        custody.callback(os.close, journal_descriptor)
        segment_root_descriptor = require_owner_subdirectory(
            journal_descriptor,
            "segments",
            label="journal segment root",
        )
        custody.callback(os.close, segment_root_descriptor)
        segment_descriptor = open_owner_subdirectory_nofollow(
            segment_root_descriptor,
            peer_id,
            label=f"segment directory for {peer_id!r}",
            missing_ok=True,
        )
        if segment_descriptor is None:
            manifest = SegmentManifest(peer_id=peer_id)
        else:
            custody.callback(os.close, segment_descriptor)
            manifest, _manifest_data = _read_manifest_at(segment_descriptor, peer_id)
        bound = manifest.bind_journal_instance(observed)
        if bound is manifest:
            return manifest.journal_instance
        if segment_descriptor is None:
            segment_descriptor = ensure_owner_subdirectory(
                segment_root_descriptor,
                peer_id,
                label=f"segment directory for {peer_id!r}",
            )
            custody.callback(os.close, segment_descriptor)
        atomic_replace_bytes_at(
            segment_descriptor,
            MANIFEST_FILE_NAME,
            bound.to_bytes(),
            label=f"segment manifest for {peer_id!r}",
        )
        return bound.journal_instance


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
    with contextlib.ExitStack() as custody:
        journal_descriptor = require_owner_subdirectory(
            state_descriptor,
            "journal",
            label="peer-journal directory",
        )
        custody.callback(os.close, journal_descriptor)
        segment_root_descriptor = require_owner_subdirectory(
            journal_descriptor,
            "segments",
            label="journal segment root",
        )
        custody.callback(os.close, segment_root_descriptor)
        segment_descriptor = ensure_owner_subdirectory(
            segment_root_descriptor,
            peer_id,
            label=f"segment directory for {peer_id!r}",
        )
        custody.callback(os.close, segment_descriptor)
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
        source_manifest, source_data = read_manifest_at(segment_descriptor, peer_id)
        if source_manifest != manifest:
            raise JournalIntegrityError(f"journal seal source changed for {peer_id!r}")
        target_data = manifest.append(record).to_bytes()
        plan = SealPlan.create(
            peer_id=peer_id,
            source_manifest=source_data,
            target_manifest=target_data,
            record=record,
        )
        write_seal_plan_at(segment_descriptor, plan)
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
            target_data,
            label=f"segment manifest for {peer_id!r}",
        )
        durable_unlink_at(
            segment_descriptor,
            SEAL_PLAN_FILE_NAME,
            label=f"seal plan for {peer_id!r}",
        )
        return read_segment_state_at(state_descriptor, peer_id)
