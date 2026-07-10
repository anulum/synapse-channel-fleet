# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — sync status surface
"""Operator-facing status of the sync daemon.

The daemon writes one JSON snapshot atomically after every cycle;
``synapse-fleet sync status`` reads it one-shot (the ``--json`` contract
mirrors ``synapse status`` in the core). Timestamps are wall-clock UNIX
seconds assigned by the daemon's injected clock.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from synapse_fleet.wire_compatibility import WireCompatibility

STATUS_FILE_NAME = "status.json"


@dataclass(frozen=True)
class PeerSyncStatus:
    """Sync state of one peer link.

    Parameters
    ----------
    peer_id : str
        Peer identifier.
    cursor : int
        Highest mirrored ``seq``.
    last_success_at : float | None
        Wall-clock time of the last successful poll; ``None`` before the
        first success.
    consecutive_failures : int
        Failed polls since the last success.
    last_error : str | None
        Bounded reason of the most recent failure, cleared on success.
    next_attempt_at : float | None
        Earliest wall-clock time of the next poll after either success or
        failure. ``None`` only before the first attempt.
    clock_skew_seconds : float | None
        Local-minus-peer clock skew in seconds, measured from the peer's
        welcome timestamp at the most recent successful poll (positive
        means the local clock is ahead). ``None`` before the first
        measurement or when the peer advertises no usable timestamp; a
        failed poll keeps the last measured value, like
        ``last_success_at``.
    wire_compatibility : WireCompatibility | None
        Core's last successful wire negotiation with this peer, including
        its observation time. A failed poll preserves the prior observation.
    caught_up : bool | None
        Whether the last completed drain saw a short page. ``False`` includes
        budget-limited partial success and failed attempts; ``None`` means no
        attempt has completed.
    budget_exhausted_reason : str | None
        ``pages``, ``events``, or ``wall_time`` when the last attempt stopped
        as a resumable partial success.
    last_cycle_pages : int
        Completed pages in the last successful or partial drain.
    last_cycle_events : int
        Newly journalled events in the last successful or partial drain.
    last_cycle_elapsed_seconds : float | None
        Elapsed duration of the last successful or partial drain.
    """

    peer_id: str
    cursor: int
    last_success_at: float | None = None
    consecutive_failures: int = 0
    last_error: str | None = None
    next_attempt_at: float | None = None
    clock_skew_seconds: float | None = None
    wire_compatibility: WireCompatibility | None = None
    caught_up: bool | None = None
    budget_exhausted_reason: str | None = None
    last_cycle_pages: int = 0
    last_cycle_events: int = 0
    last_cycle_elapsed_seconds: float | None = None


@dataclass(frozen=True)
class SyncStatus:
    """Snapshot of the whole daemon.

    Parameters
    ----------
    local_id : str
        Identity the daemon presents to peers.
    written_at : float
        Wall-clock time of the snapshot.
    peers : list[PeerSyncStatus]
        Per-peer states, peer order.
    """

    local_id: str
    written_at: float
    peers: list[PeerSyncStatus] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        """Return the JSON-shaped snapshot.

        Returns
        -------
        dict[str, object]
            Stable mapping for serialisation.
        """
        return {
            "local_id": self.local_id,
            "written_at": self.written_at,
            "peers": [
                {
                    "peer_id": peer.peer_id,
                    "cursor": peer.cursor,
                    "last_success_at": peer.last_success_at,
                    "consecutive_failures": peer.consecutive_failures,
                    "last_error": peer.last_error,
                    "next_attempt_at": peer.next_attempt_at,
                    "clock_skew_seconds": peer.clock_skew_seconds,
                    "wire_compatibility": (
                        peer.wire_compatibility.to_dict()
                        if peer.wire_compatibility is not None
                        else None
                    ),
                    "caught_up": peer.caught_up,
                    "budget_exhausted_reason": peer.budget_exhausted_reason,
                    "last_cycle_pages": peer.last_cycle_pages,
                    "last_cycle_events": peer.last_cycle_events,
                    "last_cycle_elapsed_seconds": peer.last_cycle_elapsed_seconds,
                }
                for peer in self.peers
            ],
        }


def write_status(state_dir: str | Path, status: SyncStatus) -> Path:
    """Atomically write the snapshot into the state directory.

    Parameters
    ----------
    state_dir : str | Path
        Daemon state directory.
    status : SyncStatus
        Snapshot to persist.

    Returns
    -------
    Path
        Location of the written file.
    """
    path = Path(state_dir) / STATUS_FILE_NAME
    temporary = path.with_suffix(".json.new")
    temporary.write_text(json.dumps(status.to_dict(), sort_keys=True, indent=2) + "\n")
    temporary.replace(path)
    return path


def read_status(state_dir: str | Path) -> dict[str, object] | None:
    """Read the last written snapshot, if any.

    Parameters
    ----------
    state_dir : str | Path
        Daemon state directory.

    Returns
    -------
    dict[str, object] | None
        Parsed snapshot, or ``None`` when the daemon has not written one.
    """
    path = Path(state_dir) / STATUS_FILE_NAME
    if not path.exists():
        return None
    return dict(json.loads(path.read_text()))
