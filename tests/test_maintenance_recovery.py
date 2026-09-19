# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — saved maintenance baseline input boundary
"""Reject stale, altered, or path-swapped operator baseline documents."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from licence_test_support import write_licence_material
from multihub_serving_test_support import write_multihub_test_material
from synapse_fleet.maintenance_recovery import (
    MaintenanceBaselineError,
    load_maintenance_baseline,
    verify_maintenance_recovery,
)
from test_maintenance_cli import _configuration


def test_recovery_baseline_requires_fresh_ready_bounded_evidence(tmp_path: Path) -> None:
    """Only a recent, ready preview with exact peer cursors can become a baseline."""
    path = tmp_path / "preview.json"
    document: dict[str, object] = {
        "schema_version": 1,
        "generated_at": 1000.0,
        "ready_for_operator": True,
        "replacement_valid": True,
        "local_id": "fleet-a",
        "current_cursors": {"hub-b": 5},
        "rollback_digest": "a" * 64,
        "findings": [{"check": "service", "state": "ok", "reason": "service_active"}],
    }
    path.write_text(json.dumps(document), encoding="utf-8")
    baseline = load_maintenance_baseline(path, now=1001.0)
    assert baseline.local_id == "fleet-a"
    assert baseline.cursors == {"hub-b": 5}

    for change in (
        {"ready_for_operator": False},
        {"replacement_valid": False},
        {"current_cursors": {"hub-b": -1}},
        {"rollback_digest": "a" * 63},
        {"schema_version": 2},
        {"findings": [{"check": "service", "state": "blocked"}]},
        {"local_id": ""},
        {"current_cursors": {}},
    ):
        path.write_text(json.dumps(document | change), encoding="utf-8")
        with pytest.raises(MaintenanceBaselineError):
            load_maintenance_baseline(path, now=1001.0)
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(MaintenanceBaselineError, match="object"):
        load_maintenance_baseline(path, now=1001.0)
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(MaintenanceBaselineError, match="stale"):
        load_maintenance_baseline(path, now=16_000.0)
    path.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
    with pytest.raises(MaintenanceBaselineError, match="duplicate"):
        load_maintenance_baseline(path, now=1001.0)
    path.write_text(json.dumps(document), encoding="utf-8")
    link = tmp_path / "swapped.json"
    link.symlink_to(path)
    with pytest.raises(MaintenanceBaselineError, match="unreadable"):
        load_maintenance_baseline(link, now=1001.0)


def test_recovery_reports_changed_scope_and_missing_retained_state(tmp_path: Path) -> None:
    """Keep an invalid active config and broken rollback separate from peer progress."""
    now = time.time()
    material = write_multihub_test_material(
        tmp_path, hub_id="hub-b", senders=("fleet-maintenance-test",), validity_days=90
    )
    licence = write_licence_material(tmp_path, hub_limit=2, expires_at=int(now) + 90 * 86_400)
    token = tmp_path / "peer.token"
    token.write_text("private-token", encoding="utf-8")
    token.chmod(0o600)
    config = _configuration(tmp_path, material, licence, 8876)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "generated_at": now,
                "ready_for_operator": True,
                "replacement_valid": True,
                "local_id": "different-fleet",
                "current_cursors": {"hub-b": 2},
                "rollback_digest": "a" * 64,
                "findings": [{"check": "service", "state": "ok", "reason": "service_active"}],
            }
        ),
        encoding="utf-8",
    )
    invalid = verify_maintenance_recovery(
        tmp_path / "missing.json",
        baseline,
        tmp_path / "rollback",
        report=None,
        service_pid=os.getpid(),
        clock=lambda: now + 1,
    )
    assert {item.reason for item in invalid.findings} == {"config_invalid"}
    broken = verify_maintenance_recovery(
        config,
        baseline,
        tmp_path / "rollback",
        report=None,
        service_pid=os.getpid(),
        tunnel_pid=999_999_999,
        clock=lambda: now + 1,
    )
    reasons = {item.reason for item in broken.findings}
    assert broken.recovered is False
    assert {
        "baseline_scope_changed",
        "rollback_changed",
        "tunnel_disconnected",
        "live_probe_unavailable",
        "cursor_unverifiable",
    } <= reasons
    with pytest.raises(ValueError, match="clock"):
        verify_maintenance_recovery(
            config,
            baseline,
            tmp_path / "rollback",
            report=None,
            clock=lambda: float("inf"),
        )
