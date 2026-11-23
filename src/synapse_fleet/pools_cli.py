# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — pools advice CLI command
"""Operator ``pools`` CLI command and ``--live`` pool-owner reporting."""

from __future__ import annotations

import argparse
import json
import math
import sys
import time

from synapse_fleet.fleet_config import FleetConfigError, load_fleet_config
from synapse_fleet.licence_gate import LicenceError, verify_licence
from synapse_fleet.peer_identity_config import configured_signer
from synapse_fleet.peer_journal import JournalIntegrityError
from synapse_fleet.pool_adverts import (
    PoolAdvice,
    advise_pools,
    fold_pool_adverts,
    mirrored_events,
    render_pool_advice,
)
from synapse_fleet.pool_live import live_report


def run_pools_command(args: argparse.Namespace) -> int:
    """Rank advertised pools from the local mirror (journal-only advertisements).

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``pools`` command arguments.

    Returns
    -------
    int
        ``0`` after rendering, ``1`` when journal integrity prevents a trustworthy
        view, or ``2`` for an invalid ``--max-age`` or, with ``--live``, an
        invalid configuration, licence or read budget.
    """
    try:
        fold = fold_pool_adverts(mirrored_events(args.state_dir))
    except (JournalIntegrityError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    try:
        advice = advise_pools(
            fold,
            now=time.time(),
            project=args.project,
            capability=args.capability,
            resource_kind=args.resource_kind,
            unit=args.unit,
            max_age_seconds=args.max_age,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.live:
        return _write_pools_live(args, advice)
    if args.json:
        print(json.dumps(advice.to_dict(), sort_keys=True))
    else:
        sys.stdout.write(render_pool_advice(advice))
    return 0


def _write_pools_live(args: argparse.Namespace, advice: PoolAdvice) -> int:
    """Render the advice with the owners' live readings of the linked pools."""
    try:
        if not args.config:
            raise FleetConfigError("--live needs --config, which holds the peers and pool_links")
        if isinstance(args.attempts, bool) or args.attempts < 1:
            raise FleetConfigError("--attempts must be at least 1")
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            raise FleetConfigError("--timeout must be a positive number")
        config = load_fleet_config(args.config, credentials_directory=args.credentials_dir)
        verify_licence(
            config.licence_file, config.licence_trust_store, required_hubs=len(config.peers) + 1
        )
        # Every owner read signs with the one configured identity: an unusable key is a
        # configuration refusal here, not a failure of each pool's owner.
        configured_signer(config)
    except (FleetConfigError, LicenceError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(
        live_report(advice, config, timeout=args.timeout, attempts=args.attempts, as_json=args.json)
    )
    return 0
