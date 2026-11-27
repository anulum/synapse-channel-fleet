# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — sync run CLI command
"""Operator ``sync run`` CLI command composing the durable sync daemon."""

from __future__ import annotations

import argparse
import asyncio
import sys

from synapse_fleet.daemon_lifecycle import run_daemon
from synapse_fleet.federation_trust import FleetTrustError
from synapse_fleet.fleet_config import FleetConfigError
from synapse_fleet.licence_gate import LicenceError
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal
from synapse_fleet.peer_transport_selection import default_fetcher_factory
from synapse_fleet.sync_cli_config import resolve_sync_config
from synapse_fleet.sync_daemon import SyncDaemon
from synapse_fleet.token_source import TokenSourceError


def run_sync_command(args: argparse.Namespace) -> int:
    """Compose and drive the durable fleet sync daemon for ``sync run``.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``sync run`` arguments.

    Returns
    -------
    int
        ``0`` on clean exit, ``2`` on configuration, trust, licence, or
        journal-integrity refusal.
    """
    try:
        runtime = resolve_sync_config(args)
        daemon = SyncDaemon(
            local_id=runtime.local_id,
            links=runtime.links,
            journal=PeerJournal(runtime.state_dir, policy=runtime.journal_policy),
            fetcher_factory=default_fetcher_factory(
                runtime.local_id,
                trust_by_peer=runtime.trust_by_peer,
                signer=runtime.signer,
            ),
            drain_budget=runtime.drain_budget,
            max_concurrency=runtime.max_concurrency,
        )
        asyncio.run(
            run_daemon(
                daemon,
                runtime.state_dir,
                runtime.once,
                args.observed_export_file,
                args.observed_source_id,
                metrics_bind=getattr(args, "metrics_bind", None),
            )
        )
    except (
        ValueError,
        JournalIntegrityError,
        FleetTrustError,
        FleetConfigError,
        LicenceError,
        TokenSourceError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0
