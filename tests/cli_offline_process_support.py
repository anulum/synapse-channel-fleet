# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real offline operator workflow process
"""Run isolated public CLI workflows without importing the test runner or starting a hub."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from cli_offline_federation_support import federation
from cli_offline_runtime_support import prepare_root, receipt
from cli_offline_views_support import corrupt_views, health, observed, pools


def main() -> None:
    """Require complete real-process outcomes for one explicitly owned workflow."""
    parser = argparse.ArgumentParser()
    for name in ("root", "licence", "trust"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument(
        "--phase", choices=("observed", "corrupt", "health", "pools", "federation"), required=True
    )
    args = parser.parse_args()
    runtime = prepare_root(Path(args.root))
    try:
        if args.phase == "observed":
            observed(runtime)
        elif args.phase == "corrupt":
            corrupt_views(runtime)
        elif args.phase == "health":
            health(runtime, Path(args.licence), Path(args.trust))
        elif args.phase == "pools":
            pools(runtime)
        else:
            federation(runtime)
        proof: dict[str, object] = {
            "os": os.name,
            "actual_probe_pid": os.getpid(),
            "phase": args.phase,
            "actual_cli_commands": runtime.calls,
            "standing_services_changed": False,
            "hubs_started": 0,
            "physical_federation_acceptance": False,
        }
        receipt(runtime.root / "installed-offline-proof.json", proof)
        print(json.dumps(proof))
    finally:
        runtime.close()


if __name__ == "__main__":
    main()
