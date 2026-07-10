# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — scheduler CLI configuration and rendering
"""Keep sync scheduling options and progress text out of the root CLI."""

from __future__ import annotations

import argparse
from collections.abc import Mapping

from synapse_fleet.peer_drain import (
    DEFAULT_MAX_DRAIN_EVENTS,
    DEFAULT_MAX_DRAIN_PAGES,
    DEFAULT_MAX_DRAIN_SECONDS,
    DrainBudget,
)

DEFAULT_MAX_CONCURRENCY = 4
"""Default simultaneous-peer ceiling for the deprecated flag surface."""


def configure_sync_scheduling_parser(parser: argparse.ArgumentParser) -> None:
    """Add bounded scheduler options to ``sync run``.

    Parameters
    ----------
    parser : argparse.ArgumentParser
        Existing ``sync run`` parser.
    """
    parser.add_argument(
        "--max-concurrency",
        type=int,
        default=None,
        help="maximum peers polled simultaneously",
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=None,
        help="maximum pages drained from one peer per cycle",
    )
    parser.add_argument(
        "--max-events",
        type=int,
        default=None,
        help="maximum new events journalled from one peer per cycle",
    )
    parser.add_argument(
        "--max-peer-seconds",
        type=float,
        default=None,
        help="maximum elapsed seconds spent on one peer per cycle",
    )


def drain_budget_from_args(args: argparse.Namespace) -> DrainBudget:
    """Build the strict drain budget from parsed CLI values.

    Parameters
    ----------
    args : argparse.Namespace
        ``sync run`` arguments configured by
        :func:`configure_sync_scheduling_parser`.

    Returns
    -------
    DrainBudget
        Validated page, event, and wall-time limits.

    Raises
    ------
    ValueError
        If any parsed limit is invalid.
    """
    return DrainBudget(
        max_pages=args.max_pages if args.max_pages is not None else DEFAULT_MAX_DRAIN_PAGES,
        max_events=args.max_events if args.max_events is not None else DEFAULT_MAX_DRAIN_EVENTS,
        max_seconds=(
            args.max_peer_seconds
            if args.max_peer_seconds is not None
            else DEFAULT_MAX_DRAIN_SECONDS
        ),
    )


def render_sync_progress(peer: Mapping[str, object]) -> str:
    """Render additive caught-up and budget fields from a status peer.

    Old status snapshots omit these fields and therefore render no suffix.

    Parameters
    ----------
    peer : Mapping[str, object]
        One peer mapping from ``status.json``.

    Returns
    -------
    str
        Empty for a legacy snapshot, otherwise caught-up state, optional
        exhaustion reason, pages, and new-event count.
    """
    caught_up = peer.get("caught_up")
    if not isinstance(caught_up, bool):
        return ""
    progress = f" caught_up={str(caught_up).lower()}"
    reason = peer.get("budget_exhausted_reason")
    if isinstance(reason, str):
        progress += f" budget={reason}"
    return (
        progress
        + f" pages={peer.get('last_cycle_pages', 0)}"
        + f" events={peer.get('last_cycle_events', 0)}"
    )
