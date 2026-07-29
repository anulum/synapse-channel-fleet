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
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from synapse_fleet.journal_atomic import (
    durable_rename,
    durable_rmdir,
    durable_unlink,
    ensure_owner_directory,
)
from synapse_fleet.journal_checkpoint import CheckpointPeer, JournalCheckpoint
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_retention_plan import (
    MAX_PRUNE_PLAN_FILENAMES,
    PrunePlan,
    load_prune_plan,
    prune_plan_path,
    prune_quarantine_path,
    write_prune_plan,
)
from synapse_fleet.journal_segments import (
    read_manifest,
    read_segment_state,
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
    except OSError as exc:
        raise JournalIntegrityError(f"{label} metadata is unreadable: {exc}") from exc
    if not stat.S_ISREG(mode):
        raise JournalIntegrityError(f"{label} is not a regular file")
    return True


def _quarantine_entries(path: Path, plan: PrunePlan) -> set[str]:
    """Return a strict subset of planned files held in quarantine."""
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return set()
    except OSError as exc:
        raise JournalIntegrityError(f"journal prune quarantine is unreadable: {exc}") from exc
    if not stat.S_ISDIR(metadata.st_mode):
        raise JournalIntegrityError("journal prune quarantine is not a directory")
    mode = stat.S_IMODE(metadata.st_mode)
    if mode != 0o700:
        raise JournalIntegrityError(f"journal prune quarantine mode must be 0700, got {mode:04o}")
    try:
        entries = list(path.iterdir())
    except OSError as exc:
        raise JournalIntegrityError(f"journal prune quarantine is unreadable: {exc}") from exc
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
    closed without guessing.
    """
    plan = load_prune_plan(segment_dir)
    quarantine = prune_quarantine_path(segment_dir)
    if plan is None:
        try:
            quarantine.lstat()
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise JournalIntegrityError(f"journal prune quarantine is unreadable: {exc}") from exc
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

    root = Path(journal.state_dir)
    reports = []
    for peer_id in selected:
        reports.append(
            _prune_peer(
                active_path=root / "journal" / f"{peer_id}.jsonl",
                segment_dir=root / "journal" / "segments" / peer_id,
                peer_id=peer_id,
                proof=checkpoint.peers[peer_id],
            )
        )
    journal.verified_checkpoint()
    return reports
