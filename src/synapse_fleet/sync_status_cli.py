# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — sync status command presentation
"""Render persisted daemon status without adding command logic to the root CLI."""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import cast

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.sync_cli_scheduling import render_sync_progress
from synapse_fleet.sync_status import read_status
from synapse_fleet.wire_compatibility import (
    parse_wire_compatibility,
    render_wire_compatibility,
    wire_compatibility_warnings,
)


def run_sync_status(
    state_dir: str | Path,
    *,
    json_output: bool,
    clock: Callable[[], float] = time.time,
) -> int:
    """Print the daemon's last status snapshot.

    Parameters
    ----------
    state_dir : str | Path
        Daemon state directory containing ``status.json``.
    json_output : bool
        Emit the unchanged JSON snapshot instead of terminal lines.
    clock : Callable[[], float], default=time.time
        UNIX clock used only to derive human-readable wire observation age.

    Returns
    -------
    int
        ``0`` after a snapshot is rendered, or ``1`` before the daemon has
        written one.
    """
    try:
        snapshot = read_status(state_dir)
    except JournalIntegrityError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if snapshot is None:
        print("no status snapshot yet (daemon not run?)", file=sys.stderr)
        return 1
    if json_output:
        print(json.dumps(snapshot, sort_keys=True))
        return 0

    print(f"local_id: {snapshot['local_id']}")
    peers = cast("list[dict[str, object]]", snapshot["peers"])
    rendered_at = clock()
    for peer in peers:
        skew_value = peer.get("clock_skew_seconds")
        skew = (
            f" skew={skew_value:+.1f}s"
            if not isinstance(skew_value, bool) and isinstance(skew_value, int | float)
            else ""
        )
        wire_compatibility = parse_wire_compatibility(peer.get("wire_compatibility"))
        wire = render_wire_compatibility(wire_compatibility, now=rendered_at)
        print(
            f"  {peer['peer_id']}: cursor={peer['cursor']}"
            f" failures={peer['consecutive_failures']}"
            f" last_error={peer['last_error']}{skew}{wire}{render_sync_progress(peer)}"
        )
        for warning in wire_compatibility_warnings(wire_compatibility):
            print(f"    ! {warning}")
    return 0
