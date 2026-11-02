# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub partition-drill evidence CLI
"""Validate partition phase evidence and publish new-only JSON receipts."""

from __future__ import annotations

import argparse
import sys
from typing import TYPE_CHECKING

from synapse_fleet.fleet_config import FleetConfigError

if TYPE_CHECKING:
    from partition_drill_io import PartitionEvidenceError, publish_json
    from partition_drill_offline import build_offline_evidence
    from partition_drill_phases import build_phase_evidence
else:
    from partition_drill_io import PartitionEvidenceError, publish_json
    from partition_drill_offline import build_offline_evidence
    from partition_drill_phases import build_phase_evidence


def _common_phase(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--edge-hub", required=True)
    parser.add_argument("--peer-hub", required=True)
    parser.add_argument("--host-label", required=True)
    parser.add_argument("--out", required=True)


def _edge_phase(parser: argparse.ArgumentParser) -> None:
    _common_phase(parser)
    parser.add_argument("--config", required=True)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--status", required=True)
    parser.add_argument("--observed", required=True)


def build_parser() -> argparse.ArgumentParser:
    """Build the partition evidence command parser.

    Returns
    -------
    argparse.ArgumentParser
        Parser with four live phase actions and one offline action.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)

    baseline = actions.add_parser("baseline")
    _edge_phase(baseline)
    baseline.add_argument("--peer-claim-output", required=True)
    baseline.add_argument("--edge-denial-output", required=True)

    peer_release = actions.add_parser("peer-release")
    _common_phase(peer_release)
    peer_release.add_argument("--release-output", required=True)
    peer_release.add_argument("--timeline", required=True)

    partition = actions.add_parser("partition")
    _edge_phase(partition)
    partition.add_argument("--edge-denial-output", required=True)

    heal = actions.add_parser("heal")
    _edge_phase(heal)
    heal.add_argument("--edge-grant-output", required=True)
    heal.add_argument("--edge-release-output", required=True)
    heal.add_argument("--settled-status", required=True)
    heal.add_argument("--settled-observed", required=True)

    offline = actions.add_parser("offline")
    offline.add_argument("--baseline", required=True)
    offline.add_argument("--peer-release", required=True)
    offline.add_argument("--partition", required=True)
    offline.add_argument("--heal", required=True)
    offline.add_argument("--clock-skew", action="append", default=[], required=True)
    offline.add_argument("--skew-warn-seconds", type=float, default=5.0)
    offline.add_argument("--out", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Validate one phase or the complete offline partition proof.

    Parameters
    ----------
    argv : list[str] | None, optional
        Explicit arguments for tests; ``None`` reads :data:`sys.argv`.

    Returns
    -------
    int
        Zero for valid evidence and two for malformed or insufficient evidence.
    """
    args = build_parser().parse_args(argv)
    try:
        action = str(args.action)
        document = (
            build_offline_evidence(args)
            if action == "offline"
            else build_phase_evidence(action, args)
        )
        publish_json(args.out, document)
    except (OSError, FleetConfigError, PartitionEvidenceError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"{args.action} evidence passed: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
