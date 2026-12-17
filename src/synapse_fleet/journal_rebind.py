# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — operator rebind of one peer whose journal was replaced
"""Archive one peer's mirror and clear it so the peer binds afresh.

A peer bound to a journal instance is refused once its hub reports another one,
for example after a restore or a new hub under the same id. An operator who has
confirmed the replacement clears that peer's mirror with this module. The next
sync then reads the peer from its first event and binds the new instance.

The steps, each durable before the next:

1. every file of the peer and the checkpoint is copied into a new owner-only
   archive directory outside the state directory, with ``rebind-record.json``;
2. the checkpoint is left alone when it does not name the peer, removed when
   the peer was its only member, or rebuilt over its other peers;
3. the peer's cursor, its active journal and its segment directory are removed.

The combined checkpoint cannot be rebuilt over a sibling whose journal was
pruned against it, because that sibling's history before the prune is gone. The
rebind then refuses before it changes anything. Running the same command again
after a crash at any step completes it, or refuses with a named reason.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from synapse_channel.federation_api.models import (
    JournalInstance,
)

from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    durable_rmdir_at,
    durable_unlink_at,
    ensure_owner_directory,
    open_owner_subdirectory_nofollow,
)
from synapse_fleet.journal_checkpoint import (
    CHECKPOINT_FILE_NAME,
    LEGACY_CHECKPOINT_FILE_NAME,
    MAX_CHECKPOINT_BYTES,
    JournalCheckpoint,
    load_checkpoint_at,
    write_checkpoint_at,
)
from synapse_fleet.journal_checkpoint_ops import checkpoint_without_peer, verify_checkpoint_at
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_directories import require_owner_subdirectory
from synapse_fleet.journal_filesystem import names_at
from synapse_fleet.journal_instance_binding import journal_instance_to_json
from synapse_fleet.journal_retention import prune_pending_at
from synapse_fleet.journal_seal_recovery import seal_pending_at
from synapse_fleet.journal_segments import (
    MANIFEST_FILE_NAME,
    MAX_SEALED_SEGMENT_BYTES,
    MAX_SEGMENT_MANIFEST_BYTES,
    read_manifest_at,
)
from synapse_fleet.journal_storage import MAX_ACTIVE_JOURNAL_BYTES, MAX_CURSOR_BYTES
from synapse_fleet.peer_identity import validate_peer_id
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.safe_input_files import UnsafeInputFileError, read_owner_only_file_at

REBIND_RECORD_NAME = "rebind-record.json"
"""Forensic record written into the archive beside the copied files."""

REBIND_RECORD_VERSION = 1
"""Schema version of ``rebind-record.json``."""

CheckpointAction = Literal["none", "removed", "rebuilt"]


@dataclass(frozen=True)
class RebindReport:
    """Outcome of one completed rebind.

    Attributes
    ----------
    peer_id : str
        Peer whose mirror was cleared.
    archive_dir : str
        Absolute archive directory holding the copied files.
    previous_journal_instance : JournalInstance | None
        Instance the peer was bound to, or ``None`` when it was unbound.
    previous_cursor : int
        Durable cursor before the rebind.
    previous_segment_count : int
        Sealed segments the manifest listed before the rebind.
    checkpoint_action : CheckpointAction
        ``none``, ``removed`` or ``rebuilt``.
    """

    peer_id: str
    archive_dir: str
    previous_journal_instance: JournalInstance | None
    previous_cursor: int
    previous_segment_count: int
    checkpoint_action: CheckpointAction

    def to_dict(self) -> dict[str, object]:
        """Return the stable JSON summary."""
        return {
            "peer_id": self.peer_id,
            "archive_dir": self.archive_dir,
            "previous_journal_instance": journal_instance_to_json(self.previous_journal_instance),
            "previous_cursor": self.previous_cursor,
            "previous_segment_count": self.previous_segment_count,
            "checkpoint_action": self.checkpoint_action,
        }

    def render(self) -> str:
        """Return one operator line."""
        bound = self.previous_journal_instance
        instance = "unbound" if bound is None else f"{bound.instance} (floor {bound.floor})"
        return (
            f"{self.peer_id}: rebound; previous instance {instance}, cursor "
            f"{self.previous_cursor}, {self.previous_segment_count} sealed segments; "
            f"checkpoint {self.checkpoint_action}; archive {self.archive_dir}"
        )


def archive_target(archive_dir: str | os.PathLike[str], state_dir: str | os.PathLike[str]) -> Path:
    """Return the absolute archive path once it is safe to create.

    Parameters
    ----------
    archive_dir : str | os.PathLike[str]
        Operator-named archive directory, which must not exist yet.
    state_dir : str | os.PathLike[str]
        Fleet state directory the archive must stay outside of.

    Returns
    -------
    Path
        The archive path, unchanged by any link.

    Raises
    ------
    ValueError
        If the path exists, its parent is missing or reached through a link,
        or it lies inside the state directory.
    """
    target = Path(os.path.abspath(archive_dir))
    if os.path.lexists(target):
        raise ValueError(f"rebind archive {str(target)!r} already exists; name a new directory")
    parent = target.parent
    if os.path.islink(parent) or os.path.realpath(parent) != str(parent):
        raise ValueError("rebind archive parent must not be reached through a symbolic link")
    if not parent.is_dir():
        raise ValueError("rebind archive parent must be an existing directory")
    state = Path(os.path.realpath(state_dir))
    if state in target.parents:
        raise ValueError("rebind archive must be outside the Fleet state directory")
    return target


@contextmanager
def _required(parent: int, name: str, *, label: str) -> Iterator[int]:
    """Hold one layout directory every Fleet state root has."""
    descriptor = require_owner_subdirectory(parent, name, label=label)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


@contextmanager
def _optional(parent: int, name: str, *, label: str) -> Iterator[int | None]:
    """Hold one directory that exists only once something was written into it."""
    descriptor = open_owner_subdirectory_nofollow(parent, name, label=label, missing_ok=True)
    try:
        yield descriptor
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _read(descriptor: int, name: str, *, label: str, max_bytes: int, sealed: bool) -> bytes:
    """Read one owner-only leaf with the custody its kind requires."""
    try:
        return read_owner_only_file_at(
            descriptor,
            name,
            label=label,
            max_bytes=max_bytes,
            expected_posix_mode=0o400 if sealed else 0o600,
            require_single_link=True,
            require_read_only=sealed,
        )
    except FileNotFoundError:
        raise JournalIntegrityError(f"{label} vanished during the rebind") from None
    except UnsafeInputFileError as exc:
        raise JournalIntegrityError(f"{label} is unreadable: {exc}") from None
    except OSError:
        raise JournalIntegrityError(f"{label} is unreadable") from None


@dataclass(frozen=True)
class _Leaf:
    """One file the rebind archives: its directory below the state root and its custody."""

    parts: tuple[str, ...]
    name: str
    label: str
    max_bytes: int
    sealed: bool = False


@dataclass
class _Survey:
    """What the rebind will archive and remove, read without holding any file's bytes."""

    leaves: list[_Leaf]
    cursor: int
    segment_names: list[str]
    journal_instance: JournalInstance | None
    segment_count: int


def _survey(journal: PeerJournal, root: int, peer_id: str) -> _Survey:
    """List every surviving file of the peer and of the checkpoint, and read the manifest."""
    leaves: list[_Leaf] = []
    segment_names: list[str] = []
    instance: JournalInstance | None = None
    segment_count = 0
    cursor_name = f"{peer_id}.cursor"
    journal_name = f"{peer_id}.jsonl"
    with ExitStack() as custody:
        cursor_dir = custody.enter_context(_required(root, "cursor", label="cursor directory"))
        if cursor_name in set(names_at(cursor_dir)):
            leaves.append(_Leaf(("cursor",), cursor_name, "peer cursor", MAX_CURSOR_BYTES))
        journal_dir = custody.enter_context(
            _required(root, "journal", label="peer-journal directory")
        )
        if journal_name in set(names_at(journal_dir)):
            leaves.append(
                _Leaf(("journal",), journal_name, "active journal", MAX_ACTIVE_JOURNAL_BYTES)
            )
        segment_root = custody.enter_context(
            _required(journal_dir, "segments", label="segment root")
        )
        segment_dir = custody.enter_context(
            _optional(segment_root, peer_id, label=f"segment directory for {peer_id!r}")
        )
        if segment_dir is not None:
            manifest, _raw = read_manifest_at(segment_dir, peer_id)
            instance = manifest.journal_instance
            segment_count = len(manifest.segments)
            segment_names = sorted(names_at(segment_dir))
            for name in segment_names:
                is_manifest = name == MANIFEST_FILE_NAME
                leaves.append(
                    _Leaf(
                        ("journal", "segments", peer_id),
                        name,
                        f"segment file {name!r}",
                        MAX_SEGMENT_MANIFEST_BYTES if is_manifest else MAX_SEALED_SEGMENT_BYTES,
                        sealed=not is_manifest,
                    )
                )
        checkpoint_dir = custody.enter_context(
            _optional(root, "checkpoint", label="journal checkpoint directory")
        )
        if checkpoint_dir is not None:
            present = set(names_at(checkpoint_dir))
            for name in (CHECKPOINT_FILE_NAME, LEGACY_CHECKPOINT_FILE_NAME):
                if name in present:
                    leaves.append(
                        _Leaf(("checkpoint",), name, "journal checkpoint", MAX_CHECKPOINT_BYTES)
                    )
    return _Survey(
        leaves=leaves,
        cursor=journal.cursor_at(root, peer_id),
        segment_names=segment_names,
        journal_instance=instance,
        segment_count=segment_count,
    )


@contextmanager
def _source_directory(root: int, parts: tuple[str, ...]) -> Iterator[int]:
    """Hold the directory below the state root that one leaf lives in."""
    with ExitStack() as custody:
        descriptor = root
        for part in parts:
            descriptor = custody.enter_context(
                _required(descriptor, part, label=f"rebind source directory {part!r}")
            )
        yield descriptor


def _write_archive(target: Path, root: int, survey: _Survey, record: dict[str, object]) -> None:
    """Copy each leaf into a new archive one at a time, then write the record last.

    Only one file's bytes are held at a time: each leaf is read with its custody,
    written durably, hashed and dropped before the next is read, so the archive of
    a long-lived mirror needs no more memory than its largest segment.
    """
    ensure_owner_directory(target, label="rebind archive directory")
    archived: list[dict[str, object]] = []
    for leaf in survey.leaves:
        with _source_directory(root, leaf.parts) as directory:
            data = _read(
                directory, leaf.name, label=leaf.label, max_bytes=leaf.max_bytes, sealed=leaf.sealed
            )
        destination = target.joinpath(*leaf.parts)
        ensure_owner_directory(destination, label="rebind archive directory")
        atomic_replace_bytes(destination / leaf.name, data, label="rebind archive file")
        archived.append(
            {
                "path": "/".join((*leaf.parts, leaf.name)),
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
        del data
    atomic_replace_bytes(
        target / REBIND_RECORD_NAME,
        json.dumps({**record, "archived_files": archived}, sort_keys=True, indent=2).encode("ascii")
        + b"\n",
        label="rebind record",
    )


@dataclass(frozen=True)
class _CheckpointPlan:
    """What the rebind does to the combined checkpoint, decided before any change."""

    action: CheckpointAction
    checkpoint: JournalCheckpoint | None
    siblings: tuple[str, ...]
    pruned: tuple[str, ...]


def _checkpoint_plan(journal: PeerJournal, root: int, peer_id: str) -> _CheckpointPlan:
    """Decide the checkpoint step and name every sibling pruned against it."""
    checkpoint = load_checkpoint_at(root)
    if checkpoint is None or peer_id not in checkpoint.peers:
        return _CheckpointPlan("none", checkpoint, (), ())
    siblings = tuple(sorted(set(checkpoint.peers) - {peer_id}))
    if not siblings:
        return _CheckpointPlan("removed", checkpoint, (), ())
    pruned = tuple(
        sibling
        for sibling in siblings
        if journal.segment_state_at(root, sibling).manifest.base_last_seq != 0
    )
    return _CheckpointPlan("rebuilt", checkpoint, siblings, pruned)


def _remove_peer_files(root: int, peer_id: str, segment_names: list[str]) -> None:
    """Remove the cursor, the active journal and the segment directory, in that order."""
    with ExitStack() as custody:
        cursor_dir = custody.enter_context(_required(root, "cursor", label="cursor directory"))
        durable_unlink_at(cursor_dir, f"{peer_id}.cursor", label="peer cursor", missing_ok=True)
        journal_dir = custody.enter_context(
            _required(root, "journal", label="peer-journal directory")
        )
        durable_unlink_at(journal_dir, f"{peer_id}.jsonl", label="active journal", missing_ok=True)
        segment_root = custody.enter_context(
            _required(journal_dir, "segments", label="segment root")
        )
        segment_dir = custody.enter_context(
            _optional(segment_root, peer_id, label=f"segment directory for {peer_id!r}")
        )
        if segment_dir is None:
            return
        # Sealed segments first and the manifest last, so a crash between them
        # leaves the binding readable for the rerun's --expected-instance check.
        ordered = [name for name in segment_names if name != MANIFEST_FILE_NAME]
        ordered += [name for name in segment_names if name == MANIFEST_FILE_NAME]
        for name in ordered:
            durable_unlink_at(segment_dir, name, label="segment file", missing_ok=True)
        durable_rmdir_at(
            segment_root, peer_id, label=f"segment directory for {peer_id!r}", missing_ok=True
        )


def _apply_checkpoint(
    journal: PeerJournal,
    root: int,
    peer_id: str,
    plan: _CheckpointPlan,
    clock: Callable[[], float],
) -> None:
    """Leave, remove or rebuild the combined checkpoint for this rebind."""
    if plan.action == "removed":
        with _required(root, "checkpoint", label="journal checkpoint directory") as directory:
            for name in (CHECKPOINT_FILE_NAME, LEGACY_CHECKPOINT_FILE_NAME):
                durable_unlink_at(directory, name, label="journal checkpoint", missing_ok=True)
    elif plan.action == "rebuilt" and plan.checkpoint is not None:
        rebuilt = checkpoint_without_peer(journal, root, plan.checkpoint, peer_id, clock=clock)
        write_checkpoint_at(root, rebuilt)


def rebind_peer(
    journal: PeerJournal,
    peer_id: str,
    *,
    archive_dir: str | os.PathLike[str],
    expected_instance: str | None,
    reason: str = "",
    clock: Callable[[], float] = time.time,
) -> RebindReport:
    """Archive one peer's mirror, then clear it so its next sync binds afresh.

    The caller holds the journal's writer lease.

    Parameters
    ----------
    journal : PeerJournal
        Journal whose writer lease the caller holds.
    peer_id : str
        Retained peer to rebind.
    archive_dir : str | os.PathLike[str]
        New directory outside the state directory for the forensic copy.
    expected_instance : str | None
        The bound instance the operator confirms, copied from the refusal that
        named it. Required when the peer is bound, refused when it is not.
    reason : str, default=""
        Operator note stored in the record.
    clock : Callable[[], float], default=time.time
        UNIX wall clock for the record and a rebuilt checkpoint.

    Returns
    -------
    RebindReport
        What was archived and changed.

    Raises
    ------
    ValueError
        If the peer is unknown, the expected instance is missing, wrong or
        not allowed, or the archive target is unsafe.
    JournalIntegrityError
        If a prune or seal is pending, a sibling was pruned against the
        checkpoint, or any read, write or verification fails.
    """
    validate_peer_id(peer_id)
    target = archive_target(archive_dir, journal.state_dir)
    with journal.writer_root() as root:
        if peer_id not in journal.peers_at(root):
            raise ValueError(f"Fleet state has no retained peer: {peer_id!r}")
        plan = _checkpoint_plan(journal, root, peer_id)
        for pending in (peer_id, *plan.siblings):
            if prune_pending_at(root, pending) or seal_pending_at(root, pending):
                raise JournalIntegrityError(
                    f"peer {pending!r} has an interrupted prune or seal; run "
                    "'synapse-fleet journal verify' to recover it before the rebind"
                )
        if plan.pruned:
            names = ", ".join(repr(name) for name in plan.pruned)
            raise JournalIntegrityError(
                f"cannot rebind {peer_id!r}: the checkpoint also covers {names}, pruned against "
                "it, so it cannot be rebuilt without them. Move the whole state directory "
                "aside and resync every peer into a new one"
            )
        survey = _survey(journal, root, peer_id)
        bound = survey.journal_instance
        if bound is not None and expected_instance is None:
            raise ValueError(
                f"peer {peer_id!r} is bound to journal instance {bound.instance}; "
                "confirm it with --expected-instance"
            )
        if bound is not None and expected_instance != bound.instance:
            raise ValueError(
                f"peer {peer_id!r} is bound to journal instance {bound.instance}, "
                f"not {expected_instance}"
            )
        if bound is None and expected_instance is not None:
            raise ValueError(
                f"peer {peer_id!r} is not bound to a journal instance; "
                "rerun without --expected-instance"
            )
        record: dict[str, object] = {
            "schema_version": REBIND_RECORD_VERSION,
            "peer_id": peer_id,
            "previous_journal_instance": journal_instance_to_json(bound),
            "previous_cursor": survey.cursor,
            "previous_segment_count": survey.segment_count,
            "checkpoint_action": plan.action,
            "rebind_at": clock(),
            "reason": reason,
        }
        _write_archive(target, root, survey, record)
        _apply_checkpoint(journal, root, peer_id, plan, clock)
        _remove_peer_files(root, peer_id, survey.segment_names)
        if peer_id in journal.peers_at(root):
            raise JournalIntegrityError(f"peer {peer_id!r} still has mirror state after the rebind")
        verify_checkpoint_at(journal, root)
    return RebindReport(
        peer_id=peer_id,
        archive_dir=str(target),
        previous_journal_instance=bound,
        previous_cursor=survey.cursor,
        previous_segment_count=survey.segment_count,
        checkpoint_action=plan.action,
    )
