# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — crash recovery for interrupted segment seals and atomic temp files
"""Reconcile write-ahead seal plans and verified interrupted atomic temp files."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path
from typing import cast

from synapse_fleet.journal_atomic import (
    atomic_replace_bytes_at,
    durable_unlink_at,
    open_owner_directory_nofollow,
    open_owner_subdirectory_nofollow,
    seal_read_only_at,
)
from synapse_fleet.journal_codec import JournalIntegrityError, decode_journal
from synapse_fleet.journal_filesystem import names_at, stat_at
from synapse_fleet.journal_manifest_codec import sha256_hex
from synapse_fleet.journal_seal_plan import (
    SEAL_PLAN_FILE_NAME,
    SealPlan,
    is_atomic_temp_name,
    load_seal_plan_at,
)
from synapse_fleet.journal_segments import (
    MANIFEST_FILE_NAME,
    MAX_SEALED_SEGMENT_BYTES,
    read_manifest_at,
)
from synapse_fleet.safe_input_files import UnsafeInputFileError, read_owner_only_file_at


def _regular_file_exists_at(directory_descriptor: int, name: str, *, label: str) -> bool:
    """Check one regular leaf beneath a held directory without following links."""
    try:
        mode = stat_at(directory_descriptor, name).st_mode
    except FileNotFoundError:
        return False
    except OSError:
        raise JournalIntegrityError(f"{label} metadata is unreadable") from None
    if not stat.S_ISREG(mode):
        raise JournalIntegrityError(f"{label} is not a regular file")
    return True


def _validate_atomic_temp_at(segment_descriptor: int, name: str) -> None:
    """Require an atomic temp file to be an owner-only single-link regular file."""
    try:
        metadata = stat_at(segment_descriptor, name)
    except OSError:
        raise JournalIntegrityError(f"temporary file {name!r} metadata is unreadable") from None
    if not stat.S_ISREG(metadata.st_mode):
        raise JournalIntegrityError(f"temporary file {name!r} is not a regular file")
    if metadata.st_nlink != 1:
        raise JournalIntegrityError(f"temporary file {name!r} must have exactly one link")
    if os.name == "posix":
        if metadata.st_uid != os.geteuid():
            raise JournalIntegrityError(
                f"temporary file {name!r} must be owned by the effective user"
            )
        if stat.S_IMODE(metadata.st_mode) != 0o600:
            raise JournalIntegrityError(f"temporary file {name!r} mode must be 0600")


def _sweep_atomic_temps_at(segment_descriptor: int, peer_id: str) -> bool:
    """Durably remove verified stale atomic temp files inside a peer segment dir."""
    try:
        entries = names_at(segment_descriptor)
    except OSError:
        raise JournalIntegrityError(f"segment directory for {peer_id!r} is unreadable") from None
    swept = False
    for name in sorted(entries):
        if not is_atomic_temp_name(name):
            continue
        _validate_atomic_temp_at(segment_descriptor, name)
        durable_unlink_at(
            segment_descriptor,
            name,
            label=f"stale atomic temp file {name!r}",
        )
        swept = True
    return swept


def _roll_forward_seal_at(
    segment_descriptor: int,
    peer_id: str,
    plan: SealPlan,
) -> None:
    """Verify moved segment bytes, seal read-only, and commit the target manifest."""
    record = plan.record
    try:
        data = read_owner_only_file_at(
            segment_descriptor,
            record.filename,
            label=f"sealed segment {record.filename!r}",
            max_bytes=MAX_SEALED_SEGMENT_BYTES,
            expected_posix_mode=None,
            require_single_link=True,
        )
    except UnsafeInputFileError as exc:
        raise JournalIntegrityError(
            f"sealed segment {record.filename!r} is unreadable: {exc}"
        ) from exc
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

    current_manifest, _raw = read_manifest_at(segment_descriptor, peer_id)
    target_bytes = current_manifest.append(record).to_bytes()
    if sha256_hex(target_bytes) != plan.target_manifest_sha256:
        raise JournalIntegrityError(
            f"journal seal target manifest for {peer_id!r} disagrees with plan"
        )
    seal_read_only_at(
        segment_descriptor,
        record.filename,
        label=f"segment {record.filename!r}",
    )
    atomic_replace_bytes_at(
        segment_descriptor,
        MANIFEST_FILE_NAME,
        target_bytes,
        label=f"segment manifest for {peer_id!r}",
    )


def _recover_seal_directory_at(
    journal_descriptor: int,
    segment_descriptor: int,
    peer_id: str,
) -> bool:
    """Reconcile stale atomic temp files and any pending seal plan under held FDs."""
    swept = _sweep_atomic_temps_at(segment_descriptor, peer_id)
    plan = load_seal_plan_at(segment_descriptor)
    if plan is None:
        return swept
    if plan.peer_id != peer_id:
        raise JournalIntegrityError("journal seal plan peer does not match its directory")

    _manifest, manifest_data = read_manifest_at(segment_descriptor, peer_id)
    current_digest = sha256_hex(manifest_data)
    active_name = f"{peer_id}.jsonl"
    active_exists = _regular_file_exists_at(
        journal_descriptor,
        active_name,
        label=f"active journal for {peer_id!r}",
    )
    segment_exists = _regular_file_exists_at(
        segment_descriptor,
        plan.record.filename,
        label=f"segment {plan.record.filename!r}",
    )

    if current_digest == plan.source_manifest_sha256:
        if active_exists == segment_exists:
            state = "both locations" if active_exists else "neither location"
            raise JournalIntegrityError(
                f"journal seal recovery found {plan.record.filename!r} in {state}"
            )
        if segment_exists:
            _roll_forward_seal_at(segment_descriptor, peer_id, plan)
    elif current_digest == plan.target_manifest_sha256:
        if active_exists:
            raise JournalIntegrityError(
                f"committed journal seal still retains active journal for {peer_id!r}"
            )
        if not segment_exists:
            raise JournalIntegrityError(
                f"committed journal seal is missing segment {plan.record.filename!r}"
            )
    else:
        raise JournalIntegrityError(
            f"journal seal manifest for {peer_id!r} matches neither transaction state"
        )

    durable_unlink_at(
        segment_descriptor,
        SEAL_PLAN_FILE_NAME,
        label=f"seal plan for {peer_id!r}",
    )
    return True


def recover_seal_at(state_descriptor: int, peer_id: str) -> bool:
    """Recover an interrupted segment seal or stale atomic temps beneath a held root."""
    journal_descriptor = open_owner_subdirectory_nofollow(
        state_descriptor,
        "journal",
        label="peer-journal directory",
        missing_ok=True,
    )
    if journal_descriptor is None:
        return False
    segment_root_descriptor = -1
    segment_descriptor = -1
    try:
        opened_root = open_owner_subdirectory_nofollow(
            journal_descriptor,
            "segments",
            label="journal segment root",
            missing_ok=True,
        )
        if opened_root is None:
            return False
        segment_root_descriptor = opened_root
        opened_segment = open_owner_subdirectory_nofollow(
            segment_root_descriptor,
            peer_id,
            label=f"segment directory for {peer_id!r}",
            missing_ok=True,
        )
        if opened_segment is None:
            return False
        segment_descriptor = opened_segment
        return _recover_seal_directory_at(journal_descriptor, segment_descriptor, peer_id)
    finally:
        if segment_descriptor >= 0:
            os.close(segment_descriptor)
        if segment_root_descriptor >= 0:
            os.close(segment_root_descriptor)
        os.close(journal_descriptor)


def recover_seal(active_path: Path, segment_dir: Path, peer_id: str) -> bool:
    """Recover an interrupted segment seal or stale atomic temps by path."""
    segment_descriptor = open_owner_directory_nofollow(
        segment_dir,
        label=f"segment directory for {peer_id!r}",
        missing_ok=True,
    )
    if segment_descriptor is None:
        return False
    journal_descriptor = -1
    try:
        journal_descriptor = cast(
            "int",
            open_owner_directory_nofollow(
                active_path.parent,
                label="peer-journal directory",
                missing_ok=False,
            ),
        )
        return _recover_seal_directory_at(journal_descriptor, segment_descriptor, peer_id)
    finally:
        if journal_descriptor >= 0:
            os.close(journal_descriptor)
        os.close(segment_descriptor)


def seal_pending_at(state_descriptor: int, peer_id: str) -> bool:
    """Return whether one peer holds an interrupted seal or stale atomic temp file.

    Parameters
    ----------
    state_descriptor : int
        Caller-owned descriptor of the validated state root.
    peer_id : str
        Peer whose segment directory is inspected without mutating disk.

    Returns
    -------
    bool
        ``True`` when a readable ``seal-plan-v1.json`` or verified owner-only
        atomic temp file awaits leased recovery.

    Raises
    ------
    JournalIntegrityError
        If the peer's segment directory is unreadable.
    """
    descriptors: list[int] = []
    try:
        current = state_descriptor
        for name, label in (
            ("journal", "peer-journal directory"),
            ("segments", "journal segment root"),
            (peer_id, f"segment directory for {peer_id!r}"),
        ):
            opened = open_owner_subdirectory_nofollow(current, name, label=label, missing_ok=True)
            if opened is None:
                return False
            descriptors.append(opened)
            current = opened
        if load_seal_plan_at(current) is not None:
            return True
        try:
            entries = names_at(current)
        except OSError:
            raise JournalIntegrityError(
                f"segment directory for {peer_id!r} is unreadable"
            ) from None
        for entry in sorted(entries):
            if is_atomic_temp_name(entry):
                _validate_atomic_temp_at(current, entry)
                return True
        return False
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
