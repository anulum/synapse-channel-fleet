# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — checkpoint verification and persistence operations
"""Relate versioned checkpoints to the current durable journal chain."""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Protocol

from synapse_channel.core.multihub_merge import HubEvent
from synapse_channel.core.persistence import StoredEvent

from synapse_fleet.journal_checkpoint import (
    CheckpointPeer,
    JournalCheckpoint,
    load_checkpoint_at,
    write_checkpoint_at,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_replay import JournalReplayPlan
from synapse_fleet.journal_segments import SegmentState


class CheckpointJournal(Protocol):
    """Filesystem operations required by checkpoint maintenance."""

    def open_checkpoint_root(self) -> int:
        """Prepare recovery and return one held owner state root."""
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

    def seal_active_at(
        self,
        state_descriptor: int,
        peer_id: str,
        *,
        force: bool = False,
    ) -> SegmentState:
        """Seal one peer beneath the held root."""
        ...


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
        If pruning lacks a checkpoint, the cursor regressed, or the current
        manifest no longer descends from the checkpoint's proven chain.
    """
    manifest = state.manifest
    if proof is None:
        if manifest.base_last_seq != 0:
            raise JournalIntegrityError(
                f"pruned segment base for {peer_id!r} has no checkpoint proof"
            )
        return
    if proof.cursor > cursor:
        raise JournalIntegrityError(
            f"checkpoint cursor {proof.cursor} for {peer_id!r} exceeds durable cursor {cursor}"
        )
    accepted_bases = {
        (proof.base_last_seq, proof.base_chain_sha256),
        (proof.sealed_last_seq, proof.sealed_chain_sha256),
    }
    current_base = (manifest.base_last_seq, manifest.base_chain_sha256)
    if current_base not in accepted_bases:
        raise JournalIntegrityError(
            f"segment base for {peer_id!r} is not proven by the current checkpoint"
        )
    retained_chains = {
        manifest.base_chain_sha256,
        *(record.chain_sha256 for record in manifest.segments),
    }
    if proof.sealed_chain_sha256 not in retained_chains:
        raise JournalIntegrityError(
            f"checkpoint segment head for {peer_id!r} is absent from the manifest chain"
        )


def _verify_checkpoint_at(
    journal: CheckpointJournal,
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


def verify_checkpoint(journal: CheckpointJournal) -> JournalCheckpoint | None:
    """Load a checkpoint only when every durable proof still matches.

    Parameters
    ----------
    journal : CheckpointJournal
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
    state_descriptor = journal.open_checkpoint_root()
    try:
        return _verify_checkpoint_at(journal, state_descriptor)
    finally:
        os.close(state_descriptor)


def make_replay_plan(journal: CheckpointJournal) -> JournalReplayPlan:
    """Return a verified checkpoint and only the raw suffix after it."""
    state_descriptor = journal.open_checkpoint_root()
    try:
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
    finally:
        os.close(state_descriptor)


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
    clock : Callable[[], float]
        UNIX wall clock stamped into the checkpoint.

    Returns
    -------
    JournalCheckpoint
        Persisted checkpoint after an exact read-back verification.
    """
    state_descriptor = journal.open_checkpoint_root()
    try:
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
    finally:
        os.close(state_descriptor)
