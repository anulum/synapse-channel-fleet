# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — shipped cross-hub federated OTel ceremony journey
"""Run export and offline phases over real hubs, Fleet sync, and OTLP bytes."""

from __future__ import annotations

import hashlib
import json
import stat
import subprocess
import sys
from pathlib import Path

from hang_guard import HANG_GUARD_SECONDS
from otel_test_support import (
    FLEET_BIN,
    HUB_A,
    HUB_B,
    ROOT,
    capturing_collector,
    running_hub,
    seed_cross_hub_dependency,
    write_live_fleet_config,
)

SCRIPT = ROOT / "demos" / "cross-hub" / "otel_federated_trace.sh"
BASH = Path("/usr/bin/bash")


def test_shipped_export_and_offline_phases_bind_real_collector_capture(tmp_path: Path) -> None:
    capture_path = tmp_path / "collector-request.pb"
    receipt = tmp_path / "export-receipt.json"
    with capturing_collector(capture_path) as collector:
        with running_hub(tmp_path, HUB_A) as hub_a, running_hub(tmp_path, HUB_B) as hub_b:
            seed_cross_hub_dependency(hub_a, hub_b)
            state_dir = tmp_path / "state"
            config = write_live_fleet_config(
                tmp_path,
                state_dir=state_dir,
                hubs=(hub_a, hub_b),
            )
            exported = subprocess.run(
                [
                    str(BASH),
                    str(SCRIPT),
                    "export",
                    "--fleet-config",
                    str(config),
                    "--state-dir",
                    str(state_dir),
                    "--collector-endpoint",
                    collector.base_url,
                    "--receipt",
                    str(receipt),
                    "--hub",
                    HUB_B,
                    "--hub",
                    HUB_A,
                    "--attribute-profile",
                    "structural",
                    "--fleet-bin",
                    str(FLEET_BIN),
                    "--timeout-seconds",
                    "30",
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
                timeout=60,
            )

    assert exported.returncode == 0, exported.stdout + exported.stderr
    assert "export passed" in exported.stdout
    assert receipt.is_file()
    assert capture_path.is_file() and capture_path.stat().st_size > 0
    assert stat.S_IMODE(receipt.stat().st_mode) == 0o600
    assert stat.S_IMODE(capture_path.stat().st_mode) == 0o600

    verdict_path = tmp_path / "offline-verdict.json"
    offline = subprocess.run(
        [
            str(BASH),
            str(SCRIPT),
            "offline",
            "--receipt",
            str(receipt),
            "--collector-capture",
            str(capture_path),
            "--host-label",
            "loopback-protocol-test",
            "--clock-skew",
            f"{HUB_A}=0.25",
            "--clock-skew",
            f"{HUB_B}=-0.5",
            "--out",
            str(verdict_path),
            "--python-bin",
            sys.executable,
            "--timeout-seconds",
            "30",
        ],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )

    assert offline.returncode == 0, offline.stdout + offline.stderr
    assert "physical=false visualisation=false" in offline.stdout
    assert stat.S_IMODE(verdict_path.stat().st_mode) == 0o600
    verdict = json.loads(verdict_path.read_text(encoding="utf-8"))
    digest = verdict.pop("verdict_sha256")
    canonical = json.dumps(verdict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    assert digest == hashlib.sha256(canonical).hexdigest()
    assert verdict["verdict"] == "collector-protocol-replay-passed"
    assert verdict["collector_protocol_capture_bound"] is True
    assert verdict["federated_trace_proven"] is True
    assert verdict["attribute_profile"] == "structural"
    assert verdict["sensitive_attributes_allowed"] is False
    assert verdict["federation_link_count"] >= 1
    assert verdict["physical_host_separation_proven"] is False
    assert verdict["collector_visualisation_proven"] is False
