# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — explicit checkpoint-proven journal retention
"""Prune immutable evidence through a verified checkpoint transactionally."""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from synapse_fleet.journal_atomic import (
    atomic_replace_bytes_at,
    durable_rename,
    durable_rename_at,
    durable_rmdir,
    durable_rmdir_at,
    durable_unlink,
    durable_unlink_at,
    ensure_owner_directory,
    ensure_owner_subdirectory,
    open_owner_directory_nofollow,
    open_owner_subdirectory_nofollow,
)
from synapse_fleet.journal_checkpoint import CheckpointPeer, JournalCheckpoint
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_filesystem import names_at, stat_at
from synapse_fleet.journal_retention_plan import (
    MAX_PRUNE_PLAN_FILENAMES,
    PRUNE_PLAN_FILE_NAME,
    PRUNE_QUARANTINE_DIRECTORY,
    PrunePlan,
    load_prune_plan,
    load_prune_plan_at,
    prune_plan_path,
    prune_quarantine_path,
    write_prune_plan,
    write_prune_plan_at,
)
from synapse_fleet.journal_segments import (
    MANIFEST_FILE_NAME,
    _read_manifest_at,
    read_manifest,
    read_segment_state,
    read_segment_state_at,
    write_manifest,
)


class RetentionJournal(Protocol):
    """Journal facade required by explicit retention maintenance."""

    @property
    def state_dir(self) -> str | Path:
        """Return the root of the documented durable state layout."""
        ...

    def peers(self) -> list[str]:
        """Return every peer represented by durable journal state."""
        ...

    def verified_checkpoint(self) -> JournalCheckpoint | None:
        """Return the checkpoint only after full durable proof validation."""
        ...

    @property
    def has_writer_lease(self) -> bool:
        """Return whether all mutations must use the leased state root."""
        ...

    def checkpoint_root(self) -> AbstractContextManager[int]:
        """Hold one validated state root through the maintenance operation."""
        ...


@dataclass(frozen=True)
class PruneReport:
    """One peer's checkpoint-bounded retention result."""

    peer_id: str
    checkpoint_cursor: int
    segments_removed: int
    segment_bytes_removed: int
    base_last_seq: int
    remaining_segments: int

    @property
    def changed(self) -> bool:
        """Return whether immutable segment files were removed."""
        return self.segments_removed > 0

    def to_dict(self) -> dict[str, object]:
        """Return a stable JSON-shaped operator report."""
        return {
            "peer_id": self.peer_id,
            "checkpoint_cursor": self.checkpoint_cursor,
            "segments_removed": self.segments_removed,
            "segment_bytes_removed": self.segment_bytes_removed,
            "base_last_seq": self.base_last_seq,
            "remaining_segments": self.remaining_segments,
            "changed": self.changed,
        }

    def render(self) -> str:
        """Render one concise operator-facing retention result."""
        return (
            f"{self.peer_id}: removed_segments={self.segments_removed} "
            f"removed_bytes={self.segment_bytes_removed} "
            f"base_seq={self.base_last_seq} remaining_segments={self.remaining_segments}"
        )


def _sha256(data: bytes) -> str:
    """Return one lowercase SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def _regular_file_exists(path: Path, *, label: str) -> bool:
    """Return whether a path is a regular non-symlink file."""
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return False
    except OSError:
        raise JournalIntegrityError(f"{label} metadata is unreadable") from None
    if not stat.S_ISREG(mode):
        raise JournalIntegrityError(f"{label} is not a regular file")
    return True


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


def recover_prune_at(state_descriptor: int, peer_id: str) -> bool:
    """Recover one interrupted prune entirely beneath a held state-root descriptor."""
    journal_descriptor = open_owner_subdirectory_nofollow(
        state_descriptor, "journal", label="peer-journal directory"
    )
    if journal_descriptor is None:  # pragma: no cover - missing_ok is false
        raise AssertionError("required peer-journal directory was not opened")
    segment_root_descriptor = -1
    segment_descriptor = -1
    try:
        opened_root = open_owner_subdirectory_nofollow(
            journal_descriptor, "segments", label="journal segment root", missing_ok=True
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
        return _recover_prune_directory_at(segment_descriptor, peer_id)
    finally:
        if segment_descriptor >= 0:
            os.close(segment_descriptor)
        if segment_root_descriptor >= 0:
            os.close(segment_root_descriptor)
        os.close(journal_descriptor)


def prune_pending_at(state_descriptor: int, peer_id: str) -> bool:
    """Return whether one peer holds an interrupted prune, changing nothing.

    Parameters
    ----------
    state_descriptor : int
        Caller-owned descriptor of the validated state root.
    peer_id : str
        Peer whose segment directory is inspected.

    Returns
    -------
    bool
        True when the peer's segment directory holds a prune plan or a prune
        quarantine. Only a leased recovery (the sync daemon, or
        ``synapse-fleet journal verify``) may complete or roll it back.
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
        if load_prune_plan_at(current) is not None:
            return True
        quarantine = open_owner_subdirectory_nofollow(
            current,
            PRUNE_QUARANTINE_DIRECTORY,
            label=f"prune quarantine for {peer_id!r}",
            missing_ok=True,
        )
        if quarantine is None:
            return False
        os.close(quarantine)
        return True
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def _recover_prune_directory_at(segment_descriptor: int, peer_id: str) -> bool:
    """Recover a plan beneath one held peer directory without owning its handle.

    Both the leased root traversal and native standalone entrypoint use this
    same digest-bound transaction. Quarantine handles belong to this function;
    the caller retains ownership of the supplied peer-directory descriptor.
    """
    quarantine_descriptor = -1
    try:
        plan = load_prune_plan_at(segment_descriptor)
        opened_quarantine = open_owner_subdirectory_nofollow(
            segment_descriptor,
            PRUNE_QUARANTINE_DIRECTORY,
            label=f"prune quarantine for {peer_id!r}",
            missing_ok=True,
        )
        if opened_quarantine is not None:
            quarantine_descriptor = opened_quarantine
        if plan is None:
            if quarantine_descriptor >= 0:
                raise JournalIntegrityError(f"orphaned journal prune quarantine for {peer_id!r}")
            return False
        if plan.peer_id != peer_id:
            raise JournalIntegrityError("journal prune plan peer does not match its directory")
        _manifest, manifest_data = _read_manifest_at(segment_descriptor, peer_id)
        current_digest = _sha256(manifest_data)
        quarantined: set[str] = set()
        if quarantine_descriptor >= 0:
            try:
                for name in names_at(quarantine_descriptor):
                    quarantined.add(name)
                    if len(quarantined) > MAX_PRUNE_PLAN_FILENAMES:
                        raise JournalIntegrityError("journal prune quarantine exceeds plan bound")
            except OSError:
                raise JournalIntegrityError("journal prune quarantine is unreadable") from None
            extras = quarantined - set(plan.filenames)
            if extras:
                raise JournalIntegrityError(
                    "journal prune quarantine has unplanned entries: " + ", ".join(sorted(extras))
                )
            for filename in quarantined:
                _regular_file_exists_at(
                    quarantine_descriptor, filename, label=f"quarantined segment {filename!r}"
                )
        if current_digest == plan.source_manifest_sha256:
            for filename in plan.filenames:
                retained = _regular_file_exists_at(
                    segment_descriptor, filename, label=f"segment {filename!r}"
                )
                held = filename in quarantined
                if retained == held:
                    state = "both locations" if retained else "neither location"
                    raise JournalIntegrityError(
                        f"journal prune rollback found {filename!r} in {state}"
                    )
                if held:
                    durable_rename_at(
                        quarantine_descriptor,
                        filename,
                        segment_descriptor,
                        filename,
                        label=f"rollback segment {filename!r}",
                    )
        elif current_digest == plan.target_manifest_sha256:
            for filename in plan.filenames:
                if _regular_file_exists_at(
                    segment_descriptor, filename, label=f"segment {filename!r}"
                ):
                    raise JournalIntegrityError(
                        f"committed journal prune still retains {filename!r} outside quarantine"
                    )
                if filename in quarantined:
                    durable_unlink_at(
                        quarantine_descriptor, filename, label=f"pruned segment {filename!r}"
                    )
        else:
            raise JournalIntegrityError(
                f"journal prune manifest for {peer_id!r} matches neither transaction state"
            )
        if quarantine_descriptor >= 0:
            os.close(quarantine_descriptor)
            quarantine_descriptor = -1
        durable_rmdir_at(
            segment_descriptor,
            PRUNE_QUARANTINE_DIRECTORY,
            label=f"prune quarantine for {peer_id!r}",
            missing_ok=True,
        )
        durable_unlink_at(
            segment_descriptor, PRUNE_PLAN_FILE_NAME, label=f"prune plan for {peer_id!r}"
        )
        return True
    finally:
        if quarantine_descriptor >= 0:
            os.close(quarantine_descriptor)


def _quarantine_entries(path: Path, plan: PrunePlan) -> set[str]:
    """Return a strict subset of planned files held in quarantine."""
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return set()
    except OSError:
        raise JournalIntegrityError("journal prune quarantine is unreadable") from None
    if not stat.S_ISDIR(metadata.st_mode):
        raise JournalIntegrityError("journal prune quarantine is not a directory")
    mode = stat.S_IMODE(metadata.st_mode)
    if mode != 0o700:
        raise JournalIntegrityError(f"journal prune quarantine mode must be 0700, got {mode:04o}")
    try:
        entries = list(path.iterdir())
    except OSError:
        raise JournalIntegrityError("journal prune quarantine is unreadable") from None
    names = {entry.name for entry in entries}
    extras = names - set(plan.filenames)
    if extras:
        raise JournalIntegrityError(
            "journal prune quarantine has unplanned entries: " + ", ".join(sorted(extras))
        )
    for entry in entries:
        _regular_file_exists(entry, label=f"quarantined segment {entry.name!r}")
    return names


def recover_prune(segment_dir: Path, peer_id: str) -> bool:
    """Recover one interrupted peer prune from its durable manifest identity.

    Returns ``True`` when a plan was rolled back or completed. With the source
    manifest current, every quarantined file is restored. With the target
    manifest current, quarantined files are deleted. Any third state fails
    closed without guessing. Native standalone recovery retains the peer
    directory and uses the same descriptor-relative transaction as a lease.
    """
    if os.name == "nt":
        descriptor = open_owner_directory_nofollow(
            segment_dir, label=f"segment directory for {peer_id!r}", missing_ok=True
        )
        if descriptor is None:
            return False
        try:
            return _recover_prune_directory_at(descriptor, peer_id)
        finally:
            os.close(descriptor)
    plan = load_prune_plan(segment_dir)
    quarantine = prune_quarantine_path(segment_dir)
    if plan is None:
        try:
            quarantine.lstat()
        except FileNotFoundError:
            return False
        except OSError:
            raise JournalIntegrityError("journal prune quarantine is unreadable") from None
        raise JournalIntegrityError(f"orphaned journal prune quarantine for {peer_id!r}")
    if plan.peer_id != peer_id:
        raise JournalIntegrityError("journal prune plan peer does not match its directory")

    _manifest, manifest_data = read_manifest(segment_dir, peer_id)
    current_digest = _sha256(manifest_data)
    quarantined = _quarantine_entries(quarantine, plan)
    if current_digest == plan.source_manifest_sha256:
        for filename in plan.filenames:
            retained = segment_dir / filename
            held = quarantine / filename
            in_retained = _regular_file_exists(retained, label=f"segment {filename!r}")
            in_quarantine = filename in quarantined
            if in_retained == in_quarantine:
                state = "both locations" if in_retained else "neither location"
                raise JournalIntegrityError(f"journal prune rollback found {filename!r} in {state}")
            if in_quarantine:
                durable_rename(held, retained, label=f"rollback segment {filename!r}")
    elif current_digest == plan.target_manifest_sha256:
        for filename in plan.filenames:
            retained = segment_dir / filename
            if _regular_file_exists(retained, label=f"segment {filename!r}"):
                raise JournalIntegrityError(
                    f"committed journal prune still retains {filename!r} outside quarantine"
                )
            if filename in quarantined:
                durable_unlink(
                    quarantine / filename,
                    label=f"pruned segment {filename!r}",
                )
    else:
        raise JournalIntegrityError(
            f"journal prune manifest for {peer_id!r} matches neither transaction state"
        )

    durable_rmdir(quarantine, label=f"prune quarantine for {peer_id!r}", missing_ok=True)
    durable_unlink(
        prune_plan_path(segment_dir),
        label=f"prune plan for {peer_id!r}",
    )
    return True


def _prune_peer(
    *,
    active_path: Path,
    segment_dir: Path,
    peer_id: str,
    proof: CheckpointPeer,
) -> PruneReport:
    """Commit one peer's checkpoint-covered prefix in bounded transactions."""
    recover_prune(segment_dir, peer_id)
    removed_count = 0
    removed_bytes = 0
    while True:
        state = read_segment_state(active_path, segment_dir, peer_id)
        _complete_target, eligible = state.manifest.prune_through(proof.sealed_chain_sha256)
        if not eligible:
            return PruneReport(
                peer_id=peer_id,
                checkpoint_cursor=proof.cursor,
                segments_removed=removed_count,
                segment_bytes_removed=removed_bytes,
                base_last_seq=state.manifest.base_last_seq,
                remaining_segments=len(state.manifest.segments),
            )

        batch = eligible[:MAX_PRUNE_PLAN_FILENAMES]
        target, removed = state.manifest.prune_through(batch[-1].chain_sha256)
        source_manifest, source_data = read_manifest(segment_dir, peer_id)
        if source_manifest != state.manifest or not source_data:
            raise JournalIntegrityError(f"journal prune source changed for {peer_id!r}")
        target_data = target.to_bytes()
        plan = PrunePlan.create(
            peer_id=peer_id,
            source_manifest=source_data,
            target_manifest=target_data,
            filenames=tuple(record.filename for record in removed),
        )
        write_prune_plan(segment_dir, plan)
        quarantine = prune_quarantine_path(segment_dir)
        ensure_owner_directory(quarantine, label=f"prune quarantine for {peer_id!r}")
        for record in removed:
            durable_rename(
                segment_dir / record.filename,
                quarantine / record.filename,
                label=f"prune segment {record.filename!r}",
            )
        write_manifest(segment_dir, target)
        recover_prune(segment_dir, peer_id)

        verified = read_segment_state(active_path, segment_dir, peer_id)
        if verified.manifest != target:
            raise JournalIntegrityError(f"journal prune postcondition failed for {peer_id!r}")
        removed_count += len(removed)
        removed_bytes += sum(record.byte_count for record in removed)


def _prune_peer_at(
    state_descriptor: int,
    peer_id: str,
    proof: CheckpointPeer,
) -> PruneReport:
    """Prune one checkpointed peer beneath a single leased state root."""
    removed_count = 0
    removed_bytes = 0
    while True:
        recover_prune_at(state_descriptor, peer_id)
        state = read_segment_state_at(state_descriptor, peer_id)
        _complete_target, eligible = state.manifest.prune_through(proof.sealed_chain_sha256)
        if not eligible:
            return PruneReport(
                peer_id=peer_id,
                checkpoint_cursor=proof.cursor,
                segments_removed=removed_count,
                segment_bytes_removed=removed_bytes,
                base_last_seq=state.manifest.base_last_seq,
                remaining_segments=len(state.manifest.segments),
            )
        batch = eligible[:MAX_PRUNE_PLAN_FILENAMES]
        target, removed = state.manifest.prune_through(batch[-1].chain_sha256)
        journal_descriptor = open_owner_subdirectory_nofollow(
            state_descriptor, "journal", label="peer-journal directory"
        )
        if journal_descriptor is None:  # pragma: no cover - missing_ok is false
            raise AssertionError("required peer-journal directory was not opened")
        segment_root_descriptor = -1
        segment_descriptor = -1
        quarantine_descriptor = -1
        try:
            opened_root = open_owner_subdirectory_nofollow(
                journal_descriptor, "segments", label="journal segment root"
            )
            if opened_root is None:  # pragma: no cover - missing_ok is false
                raise AssertionError("required journal segment root was not opened")
            segment_root_descriptor = opened_root
            opened_segment = open_owner_subdirectory_nofollow(
                segment_root_descriptor, peer_id, label=f"segment directory for {peer_id!r}"
            )
            if opened_segment is None:  # pragma: no cover - missing_ok is false
                raise AssertionError("required peer segment directory was not opened")
            segment_descriptor = opened_segment
            source_manifest, source_data = _read_manifest_at(segment_descriptor, peer_id)
            # A mismatch here requires an external mutation despite the active writer lease.
            if source_manifest != state.manifest or not source_data:
                raise JournalIntegrityError(f"journal prune source changed for {peer_id!r}")
            target_data = target.to_bytes()
            plan = PrunePlan.create(
                peer_id=peer_id,
                source_manifest=source_data,
                target_manifest=target_data,
                filenames=tuple(record.filename for record in removed),
            )
            write_prune_plan_at(segment_descriptor, plan)
            quarantine_descriptor = ensure_owner_subdirectory(
                segment_descriptor,
                PRUNE_QUARANTINE_DIRECTORY,
                label=f"prune quarantine for {peer_id!r}",
            )
            for record in removed:
                durable_rename_at(
                    segment_descriptor,
                    record.filename,
                    quarantine_descriptor,
                    record.filename,
                    label=f"prune segment {record.filename!r}",
                )
            atomic_replace_bytes_at(
                segment_descriptor,
                MANIFEST_FILE_NAME,
                target_data,
                label=f"segment manifest for {peer_id!r}",
            )
        finally:
            if quarantine_descriptor >= 0:
                os.close(quarantine_descriptor)
            if segment_descriptor >= 0:
                os.close(segment_descriptor)
            if segment_root_descriptor >= 0:
                os.close(segment_root_descriptor)
            os.close(journal_descriptor)
        recover_prune_at(state_descriptor, peer_id)
        verified = read_segment_state_at(state_descriptor, peer_id)
        # A mismatch requires storage corruption or external mutation after the commit.
        if verified.manifest != target:
            raise JournalIntegrityError(f"journal prune postcondition failed for {peer_id!r}")
        removed_count += len(removed)
        removed_bytes += sum(record.byte_count for record in removed)


def prune_before_checkpoint(
    journal: RetentionJournal,
    peer_ids: Sequence[str] | None = None,
) -> list[PruneReport]:
    """Explicitly prune only segment prefixes proven by the current checkpoint.

    Parameters
    ----------
    journal : RetentionJournal
        Journal facade whose checkpoint has been fully verified.
    peer_ids : Sequence[str] | None
        Optional peers to prune; defaults to every checkpointed peer.

    Returns
    -------
    list[PruneReport]
        Deterministically ordered per-peer transaction results.

    Raises
    ------
    JournalIntegrityError
        If no verified checkpoint exists, a peer is not covered by it, or a
        transaction cannot be proven safe.
    """
    checkpoint = journal.verified_checkpoint()
    if checkpoint is None:
        raise JournalIntegrityError("journal prune requires a verified checkpoint")
    selected = sorted(checkpoint.peers) if peer_ids is None else list(peer_ids)
    if len(selected) != len(set(selected)):
        raise JournalIntegrityError("journal prune peer selection contains duplicates")
    uncovered = sorted(set(selected) - set(checkpoint.peers))
    if uncovered:
        raise JournalIntegrityError(
            "journal prune peers are not covered by the checkpoint: " + ", ".join(uncovered)
        )

    if journal.has_writer_lease or os.name == "nt":
        with journal.checkpoint_root() as state_descriptor:
            reports = [
                _prune_peer_at(state_descriptor, peer_id, checkpoint.peers[peer_id])
                for peer_id in selected
            ]
    else:
        root = Path(journal.state_dir)
        reports = [
            _prune_peer(
                active_path=root / "journal" / f"{peer_id}.jsonl",
                segment_dir=root / "journal" / "segments" / peer_id,
                peer_id=peer_id,
                proof=checkpoint.peers[peer_id],
            )
            for peer_id in selected
        ]
    journal.verified_checkpoint()
    return reports
