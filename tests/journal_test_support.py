# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — shared peer-journal test material
"""Build production-shaped events and locate their durable files."""

from pathlib import Path

from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent


def event(
    seq: int,
    *,
    ts: float | None = None,
    kind: str = EventKind.TASK_UPDATE,
    payload: dict[str, object] | None = None,
) -> StoredEvent:
    """Return one production-shaped stored event."""
    return StoredEvent(
        seq=seq,
        ts=1000.0 + seq if ts is None else ts,
        kind=kind,
        payload={"n": seq} if payload is None else payload,
    )


def journal_path(state_dir: Path, peer_id: str = "hub-b") -> Path:
    """Return one peer's JSONL path."""
    return state_dir / "journal" / f"{peer_id}.jsonl"


def cursor_path(state_dir: Path, peer_id: str = "hub-b") -> Path:
    """Return one peer's cursor path."""
    return state_dir / "cursor" / f"{peer_id}.cursor"


def segment_dir(state_dir: Path, peer_id: str = "hub-b") -> Path:
    """Return one peer's immutable segment directory."""
    return state_dir / "journal" / "segments" / peer_id


def manifest_path(state_dir: Path, peer_id: str = "hub-b") -> Path:
    """Return one peer's segment manifest path."""
    return segment_dir(state_dir, peer_id) / "manifest.json"


def segment_paths(state_dir: Path, peer_id: str = "hub-b") -> list[Path]:
    """Return the peer's immutable JSONL segment paths in name order."""
    return sorted(segment_dir(state_dir, peer_id).glob("*.jsonl"))
