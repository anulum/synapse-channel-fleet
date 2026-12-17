# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — checkpoint verification and persistence operations
"""Relate versioned checkpoints to the current durable journal chain."""

from __future__ import annotations

import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Protocol

from synapse_channel.federation_api.models import (
    HubEvent,
    StoredEvent,
)

from synapse_fleet.journal_checkpoint import (
    CheckpointPeer,
    JournalCheckpoint,
    load_checkpoint_at,
    write_checkpoint_at,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_manifest import SegmentManifest
from synapse_fleet.journal_replay import JournalReplayPlan
from synapse_fleet.journal_segments import SegmentState


class ReplayJournal(Protocol):
    """Filesystem reads that checkpoint verification and replay planning make."""

    def checkpoint_root(self) -> AbstractContextManager[int]:
        """Prepare recovery and retain one owner root for the transaction."""
        ...

    def peers_at(self, state_descriptor: int) -> list[str]:
        """Return peers beneath one held owner state root."""
        ...

    def segment_state_at(self, state_descriptor: int, peer_id: str) -> SegmentState:
        """Return one peer state beneath the held root."""
        ...

    def cursor_at(self, state_descriptor: int, peer_id: str) -> int:
        """Return one cursor beneath the held root."""
        ...


class CheckpointJournal(ReplayJournal, Protocol):
    """Filesystem operations required by checkpoint maintenance, sealing included."""

    def seal_active_at(
        self,
        state_descriptor: int,
        peer_id: str,
        *,
        force: bool = False,
    ) -> SegmentState:
        """Seal one peer beneath the held root."""
        ...


def _is_proven_intermediate_base(
    manifest: SegmentManifest,
    proof: CheckpointPeer,
    retained_segments: set[tuple[int, str | None]],
) -> bool:
    """Return whether a compacted base lies strictly on the checkpointed chain.

    Multi-batch pruning removes at most ``MAX_PRUNE_PLAN_FILENAMES`` segments
    per durable transaction. If pruning stops after an earlier batch commits
    its manifest, the manifest base advances to that batch's last segment while
    remaining covered segments up to ``proof.sealed_chain_sha256`` remain
    retained. Because :class:`SegmentManifest` verifies the unbroken SHA-256
    hash chain from ``manifest.base_chain_sha256`` through every retained
    segment, finding ``(proof.sealed_last_seq, proof.sealed_chain_sha256)`` in
    ``retained_segments`` proves that ``manifest.base_chain_sha256`` is an
    exact intermediate link on the checkpointed chain.
    """
    return (
        manifest.base_last_seq > proof.base_last_seq
        and manifest.base_chain_sha256 != proof.base_chain_sha256
        and (proof.sealed_last_seq, proof.sealed_chain_sha256) in retained_segments
    )


def verify_checkpoint_proof(
    peer_id: str,
    state: SegmentState,
    cursor: int,
    proof: CheckpointPeer | None,
) -> None:
    """Verify one checkpoint proof against current segment ancestry.

    Parameters
    ----------
    peer_id : str
        Peer named in bounded integrity failures.
    state : SegmentState
        Strictly verified current segment chain.
    cursor : int
        Current durable peer cursor.
    proof : CheckpointPeer | None
        Current checkpoint proof, absent for a peer first seen afterward.

    Raises
    ------
    JournalIntegrityError
        If pruning lacks a checkpoint, the cursor regressed, the manifest is no
        longer bound to the journal instance the checkpoint proves, or the
        current manifest no longer descends from the checkpoint's proven chain.

    Notes
    -----
    A proof that carries no instance accepts any manifest binding: the peer
    may have bound after that checkpoint, and the next checkpoint proves it. A
    proof that carries one refuses a manifest bound elsewhere or unbound, so
    neither a replaced manifest nor a wiped binding passes verification.
    """
    manifest = state.manifest
    if proof is None:
        if manifest.base_last_seq != 0:
            raise JournalIntegrityError(
                f"pruned segment base for {peer_id!r} has no checkpoint proof"
            )
        return
    if proof.journal_instance is not None and manifest.journal_instance != proof.journal_instance:
        raise JournalIntegrityError(
            f"segment manifest for {peer_id!r} is not bound to the journal instance "
            "its checkpoint proves"
        )
    if proof.cursor > cursor:
        raise JournalIntegrityError(
            f"checkpoint cursor {proof.cursor} for {peer_id!r} exceeds durable cursor {cursor}"
        )
    sealed_anchor = (proof.sealed_last_seq, proof.sealed_chain_sha256)
    accepted_bases = {
        (proof.base_last_seq, proof.base_chain_sha256),
        sealed_anchor,
    }
    current_base = (manifest.base_last_seq, manifest.base_chain_sha256)
    retained_segments: set[tuple[int, str | None]] = {
        (record.last_seq, record.chain_sha256) for record in manifest.segments
    }
    if current_base not in accepted_bases and not _is_proven_intermediate_base(
        manifest, proof, retained_segments
    ):
        raise JournalIntegrityError(
            f"segment base for {peer_id!r} is not proven by the current checkpoint"
        )
    retained_anchors = {current_base, *retained_segments}
    if sealed_anchor not in retained_anchors:
        raise JournalIntegrityError(
            f"checkpoint segment head for {peer_id!r} is absent from the manifest chain"
        )


def _verify_checkpoint_at(
    journal: ReplayJournal,
    state_descriptor: int,
) -> JournalCheckpoint | None:
    """Verify one checkpoint transaction beneath a held state root."""
    checkpoint = load_checkpoint_at(state_descriptor)
    peer_ids = journal.peers_at(state_descriptor)
    if checkpoint is not None:
        missing = sorted(set(checkpoint.peers) - set(peer_ids))
        if missing:
            raise JournalIntegrityError(
                "checkpoint peers are missing durable state: " + ", ".join(missing)
            )
    for peer_id in peer_ids:
        state = journal.segment_state_at(state_descriptor, peer_id)
        cursor = journal.cursor_at(state_descriptor, peer_id)
        if state.tail != cursor:
            relation = "behind" if cursor < state.tail else "ahead of"
            raise JournalIntegrityError(
                f"cursor {cursor} for {peer_id!r} is {relation} segmented journal tail {state.tail}"
            )
        proof = checkpoint.peers.get(peer_id) if checkpoint is not None else None
        verify_checkpoint_proof(peer_id, state, cursor, proof)
    return checkpoint


def verify_checkpoint_at(journal: ReplayJournal, state_descriptor: int) -> JournalCheckpoint | None:
    """Verify the checkpoint beneath a state root the caller already holds.

    Parameters
    ----------
    journal : ReplayJournal
        Strict journal storage facade.
    state_descriptor : int
        Held owner state root, for example under a writer lease.

    Returns
    -------
    JournalCheckpoint | None
        Verified checkpoint, or ``None`` when none exists.
    """
    return _verify_checkpoint_at(journal, state_descriptor)


def verify_checkpoint(journal: ReplayJournal) -> JournalCheckpoint | None:
    """Load a checkpoint only when every durable proof still matches.

    Parameters
    ----------
    journal : ReplayJournal
        Strict journal storage facade.

    Returns
    -------
    JournalCheckpoint | None
        Verified checkpoint, or ``None`` before first creation.

    Raises
    ------
    JournalIntegrityError
        If an entire checkpointed peer vanished, any segment proof fails, or
        a cursor differs from its strictly decoded journal tail.
    """
    with journal.checkpoint_root() as state_descriptor:
        return _verify_checkpoint_at(journal, state_descriptor)


def make_replay_plan(journal: ReplayJournal) -> JournalReplayPlan:
    """Return a verified checkpoint and only the raw suffix after it."""
    with journal.checkpoint_root() as state_descriptor:
        checkpoint = _verify_checkpoint_at(journal, state_descriptor)
        suffixes: dict[str, tuple[StoredEvent, ...]] = {}
        for peer_id in journal.peers_at(state_descriptor):
            start = (
                checkpoint.peers[peer_id].cursor
                if checkpoint is not None and peer_id in checkpoint.peers
                else 0
            )
            suffixes[peer_id] = tuple(
                event
                for event in journal.segment_state_at(state_descriptor, peer_id).events
                if event.seq > start
            )
        return JournalReplayPlan(checkpoint=checkpoint, suffixes=suffixes)


def persist_checkpoint(
    journal: CheckpointJournal,
    *,
    clock: Callable[[], float] = time.time,
) -> JournalCheckpoint:
    """Seal current suffixes and atomically persist a new global fold.

    Parameters
    ----------
    journal : CheckpointJournal
        Strict journal storage facade.
    clock : Callable[[], float], default=time.time
        UNIX wall clock stamped into the checkpoint.

    Returns
    -------
    JournalCheckpoint
        Persisted checkpoint after an exact read-back verification.

    Raises
    ------
    JournalIntegrityError
        If the checkpoint is refused for a peer, or its postcondition does not verify
        after writing.
    """
    with journal.checkpoint_root() as state_descriptor:
        previous = _verify_checkpoint_at(journal, state_descriptor)
        peer_ids = journal.peers_at(state_descriptor)
        for peer_id in peer_ids:
            journal.seal_active_at(state_descriptor, peer_id, force=True)

        events: list[HubEvent] = list(previous.anchors) if previous is not None else []
        proofs: dict[str, CheckpointPeer] = {}
        for peer_id in peer_ids:
            state = journal.segment_state_at(state_descriptor, peer_id)
            cursor = journal.cursor_at(state_descriptor, peer_id)
            if state.tail != cursor:
                detail = f"cursor {cursor} differs from tail {state.tail}"
                raise JournalIntegrityError(f"checkpoint refused for {peer_id!r}: {detail}")
            prior = previous.peers.get(peer_id) if previous is not None else None
            verify_checkpoint_proof(peer_id, state, cursor, prior)
            start = prior.cursor if prior is not None else 0
            suffix = [event for event in state.events if event.seq > start]
            events.extend(HubEvent.from_stored(peer_id, event) for event in suffix)
            proofs[peer_id] = CheckpointPeer(
                cursor=cursor,
                base_last_seq=state.manifest.base_last_seq,
                base_chain_sha256=state.manifest.base_chain_sha256,
                sealed_last_seq=state.manifest.sealed_last_seq,
                sealed_chain_sha256=state.manifest.head_chain_sha256,
                event_count=(prior.event_count if prior is not None else 0) + len(suffix),
                journal_instance=state.manifest.journal_instance,
            )
        checkpoint = JournalCheckpoint.create(
            created_at=clock(),
            peers=proofs,
            events=events,
        )
        write_checkpoint_at(state_descriptor, checkpoint)
        verified = _verify_checkpoint_at(journal, state_descriptor)
        if verified != checkpoint:
            raise JournalIntegrityError("journal checkpoint postcondition verification failed")
        return checkpoint


def checkpoint_without_peer(
    journal: ReplayJournal,
    state_descriptor: int,
    checkpoint: JournalCheckpoint,
    peer_id: str,
    *,
    clock: Callable[[], float] = time.time,
) -> JournalCheckpoint:
    """Return a fresh checkpoint over every other peer of ``checkpoint``.

    The new fold is built from sequence one of each remaining peer, so it can
    only stand for peers whose full history is still retained. Each proof keeps
    that peer's manifest binding.

    Parameters
    ----------
    journal : ReplayJournal
        Strict journal storage facade.
    state_descriptor : int
        Held owner state root.
    checkpoint : JournalCheckpoint
        Current verified checkpoint that names ``peer_id``.
    peer_id : str
        Peer whose contribution the new checkpoint drops.
    clock : Callable[[], float], default=time.time
        UNIX wall clock stamped into the new checkpoint.

    Returns
    -------
    JournalCheckpoint
        Self-verified checkpoint without ``peer_id``.

    Raises
    ------
    JournalIntegrityError
        If a remaining peer was pruned, or its cursor and journal disagree.
    """
    proofs: dict[str, CheckpointPeer] = {}
    events: list[HubEvent] = []
    for remaining in sorted(set(checkpoint.peers) - {peer_id}):
        state = journal.segment_state_at(state_descriptor, remaining)
        cursor = journal.cursor_at(state_descriptor, remaining)
        if state.manifest.base_last_seq != 0:
            raise JournalIntegrityError(
                f"peer {remaining!r} was pruned against the combined checkpoint; "
                "it cannot be rebuilt without that peer's pruned history"
            )
        if state.tail != cursor:
            raise JournalIntegrityError(
                f"checkpoint rebuild refused for {remaining!r}: "
                f"cursor {cursor} differs from tail {state.tail}"
            )
        events.extend(HubEvent.from_stored(remaining, event) for event in state.events)
        proofs[remaining] = CheckpointPeer(
            cursor=cursor,
            base_last_seq=0,
            base_chain_sha256=None,
            sealed_last_seq=state.manifest.sealed_last_seq,
            sealed_chain_sha256=state.manifest.head_chain_sha256,
            event_count=len(state.events),
            journal_instance=state.manifest.journal_instance,
        )
    return JournalCheckpoint.create(created_at=clock(), peers=proofs, events=events)
