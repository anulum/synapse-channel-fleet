# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual checkpoint reader and writer refusal contracts
"""Qualify both public checkpoint entry points against real storage and payload limits."""

from __future__ import annotations

import errno
import hashlib
import json
import os
from pathlib import Path

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_merge import HubEvent

from checkpoint_permission_support import deny_checkpoint_metadata
from synapse_fleet.journal_atomic import ensure_owner_directory, open_owner_directory_nofollow
from synapse_fleet.journal_checkpoint import (
    MAX_CHECKPOINT_BYTES,
    CheckpointPeer,
    JournalCheckpoint,
    checkpoint_path,
    load_checkpoint,
    load_checkpoint_at,
    write_checkpoint,
    write_checkpoint_at,
)
from synapse_fleet.journal_codec import JournalIntegrityError


def _load(state: Path, held: bool) -> JournalCheckpoint | None:
    """Read through the selected public held-root or standalone entry point."""
    if not held:
        return load_checkpoint(state)
    root = open_owner_directory_nofollow(state, label="checkpoint fixture")
    assert root is not None
    try:
        return load_checkpoint_at(root)
    finally:
        os.close(root)


def _record(state: Path, case: str, proof: dict[str, object]) -> None:
    """Retain actual observations in the configured qualification namespace."""
    target = os.environ.get("FLEET_RECOVERY_RECEIPT_DIR")
    if target is not None:
        identity = hashlib.sha256(os.fsencode(state)).hexdigest()[:16]
        with (Path(target) / f"{case}-{identity}.json").open("x") as stream:
            json.dump({"pid": os.getpid(), "platform": os.name, **proof}, stream)


@pytest.mark.parametrize("held", [False, True])
def test_checkpoint_missing_directory_is_read_only_then_public_write_recovers(
    tmp_path: Path, held: bool
) -> None:
    """An uninitialised checkpoint read creates nothing and the public writer recovers it."""
    state = tmp_path / "state"
    ensure_owner_directory(state, label="checkpoint fixture")
    directory = checkpoint_path(state).parent
    assert not directory.exists() and list(state.iterdir()) == []
    assert _load(state, held) is None
    assert not directory.exists() and list(state.iterdir()) == []
    original = JournalCheckpoint.create(created_at=1.0, peers={}, events=[])
    leaf = write_checkpoint(state, original)
    assert leaf.is_file() and _load(state, held) == original
    assert list(state.iterdir()) == [directory] and list(directory.iterdir()) == [leaf]
    _record(
        state,
        f"missing-directory-{held}",
        {"missing_returned_none": True, "read_created_nothing": True, "recovered": True},
    )


@pytest.mark.parametrize("held", [False, True])
def test_checkpoint_missing_leaf_is_absent_then_public_write_recovers(
    tmp_path: Path, held: bool
) -> None:
    """A genuinely removed checkpoint is absent and a subsequent atomic write restores it."""
    state = tmp_path / "state"
    ensure_owner_directory(state, label="checkpoint fixture")
    original = JournalCheckpoint.create(created_at=1.0, peers={}, events=[])
    leaf = write_checkpoint(state, original)
    assert _load(state, held) == original
    leaf.unlink()
    assert _load(state, held) is None
    write_checkpoint(state, original)
    assert _load(state, held) == original
    _record(state, f"missing-{held}", {"missing_returned_none": True, "recovered": True})


@pytest.mark.parametrize("held", [False, True])
def test_checkpoint_refuses_a_real_directory_in_place_of_its_leaf(
    tmp_path: Path, held: bool
) -> None:
    """A matching directory cannot be decoded as a checkpoint or removed by its reader."""
    state = tmp_path / "state"
    ensure_owner_directory(state, label="checkpoint fixture")
    original = JournalCheckpoint.create(created_at=1.0, peers={}, events=[])
    leaf = write_checkpoint(state, original)
    leaf.unlink()
    leaf.mkdir()
    with pytest.raises(JournalIntegrityError, match="checkpoint is unreadable"):
        _load(state, held)
    assert leaf.is_dir() and list(leaf.iterdir()) == []
    leaf.rmdir()
    write_checkpoint(state, original)
    assert _load(state, held) == original
    _record(state, f"directory-{held}", {"refused": True, "recovered": True})


@pytest.mark.parametrize("held", [False, True])
def test_checkpoint_wraps_real_permission_failure_after_parent_validation(
    tmp_path: Path, held: bool
) -> None:
    """Kernel access denial maps to the same unreadable result and restores original custody."""
    state = tmp_path / "state"
    ensure_owner_directory(state, label="checkpoint fixture")
    original = JournalCheckpoint.create(created_at=1.0, peers={}, events=[])
    leaf = write_checkpoint(state, original)
    before = leaf.read_bytes()
    with deny_checkpoint_metadata(leaf) as observations:
        with pytest.raises(JournalIntegrityError, match="^journal checkpoint is unreadable$"):
            _load(state, held)
    assert observations == [errno.EACCES]
    assert leaf.read_bytes() == before
    assert _load(state, held) == original
    _record(
        state,
        f"permission-{held}",
        {"kernel_errno": observations[0], "bytes_preserved": True, "recovered": True},
    )


@pytest.mark.parametrize("held", [False, True])
def test_checkpoint_write_refuses_a_real_oversized_fold_and_preserves_the_old_file(
    tmp_path: Path, held: bool
) -> None:
    """An actual large progress payload cannot replace the previous verified checkpoint."""
    state = tmp_path / "state"
    ensure_owner_directory(state, label="checkpoint fixture")
    original = JournalCheckpoint.create(created_at=1.0, peers={}, events=[])
    leaf = write_checkpoint(state, original)
    before = leaf.read_bytes()
    text = "progress-" * (MAX_CHECKPOINT_BYTES // len("progress-") + 1)
    large = JournalCheckpoint.create(
        created_at=2.0,
        peers={
            "hub-b": CheckpointPeer(
                cursor=1,
                base_last_seq=0,
                base_chain_sha256=None,
                sealed_last_seq=0,
                sealed_chain_sha256=None,
            )
        },
        events=[
            HubEvent(
                hub_id="hub-b",
                seq=1,
                ts=1.0,
                kind=EventKind.LEDGER_PROGRESS,
                payload={"task_id": "large-progress", "text": text},
            )
        ],
    )
    with pytest.raises(JournalIntegrityError, match="retain the full journal"):
        if held:
            root = open_owner_directory_nofollow(state, label="checkpoint fixture")
            assert root is not None
            try:
                write_checkpoint_at(root, large)
            finally:
                os.close(root)
        else:
            write_checkpoint(state, large)
    assert leaf == checkpoint_path(state)
    assert leaf.read_bytes() == before
    assert list(leaf.parent.iterdir()) == [leaf]
    assert _load(state, held) == original
    write_checkpoint(state, JournalCheckpoint.create(created_at=3.0, peers={}, events=[]))
    assert _load(state, held) is not None
    _record(
        state,
        f"oversized-{held}",
        {"payload_bytes": len(text), "old_bytes_preserved": True, "recovered": True},
    )
