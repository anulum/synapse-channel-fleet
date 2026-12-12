# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — fail-closed maintenance diagnostics
"""Exercise public preview behavior for malformed and unavailable evidence."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Literal, cast

import pytest

from licence_test_support import write_licence_material
from multihub_serving_test_support import write_multihub_test_material
from runtime_type_support import raises_for_invalid_argument
from synapse_fleet.doctor import DoctorReport, PeerDiagnosis
from synapse_fleet.maintenance_material import _certificate_dates
from synapse_fleet.maintenance_preflight import build_maintenance_preview
from synapse_fleet.maintenance_rollback import state_evidence_digest
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal
from test_maintenance_cli import _configuration


def _reasons(report: object) -> set[str]:
    """Collect operator-facing reasons from a preview result."""
    from synapse_fleet.maintenance_report import MaintenanceReport

    assert isinstance(report, MaintenanceReport)
    return {item.reason for item in report.findings}


def test_preview_rejects_missing_config_replacement_and_rollback_scope(tmp_path: Path) -> None:
    """Refuse absent inputs, changed identity and the active state as rollback."""
    material = write_multihub_test_material(
        tmp_path, hub_id="hub-b", senders=("fleet-maintenance-test",), validity_days=90
    )
    licence = write_licence_material(
        tmp_path, hub_limit=2, expires_at=int(time.time()) + 90 * 86_400
    )
    token_path = tmp_path / "peer.token"
    token_path.write_text("private-token", encoding="utf-8")
    token_path.chmod(0o600)
    config = _configuration(tmp_path, material, licence, 8876)
    missing = tmp_path / "missing.json"
    bad = build_maintenance_preview(missing, config, tmp_path / "rollback", report=None)
    assert _reasons(bad) == {"config_invalid"}
    assert bad.ready_for_operator is False
    invalid_replacement = build_maintenance_preview(
        config, missing, tmp_path / "rollback", report=None, service_pid=os.getpid()
    )
    assert "config_invalid" in _reasons(invalid_replacement)
    assert invalid_replacement.replacement_valid is False
    assert "rollback_unverifiable" in _reasons(invalid_replacement)

    changed = json.loads(config.read_text(encoding="utf-8"))
    changed["local_id"] = "other-fleet"
    replacement = tmp_path / "other.json"
    replacement.write_text(json.dumps(changed), encoding="utf-8")
    changed_scope = build_maintenance_preview(
        config, replacement, tmp_path / "state", report=None, service_pid=os.getpid()
    )
    assert "replacement_scope_changed" in _reasons(changed_scope)
    assert "rollback_location_invalid" in _reasons(changed_scope)
    assert changed_scope.replacement_valid is False

    token_path.unlink()
    missing_token = build_maintenance_preview(
        config, config, tmp_path / "rollback", report=None, service_pid=os.getpid()
    )
    assert "token_unavailable" in _reasons(missing_token)
    token_path.write_text("private-token", encoding="utf-8")
    token_path.chmod(0o600)
    future = build_maintenance_preview(
        config,
        config,
        tmp_path / "rollback",
        report=None,
        service_pid=os.getpid(),
        clock=lambda: time.time() + 70 * 86_400,
    )
    assert {"licence_expires_soon", "certificate_expires_soon"} <= _reasons(future)
    early = build_maintenance_preview(
        config,
        config,
        tmp_path / "rollback",
        report=None,
        service_pid=os.getpid(),
        clock=lambda: time.time() - 86_400,
    )
    assert "certificate_not_yet_valid" in _reasons(early)
    invalid_licence = json.loads(config.read_text(encoding="utf-8"))
    invalid_licence["licence_trust_store"] = str(tmp_path / "missing-trust.json")
    invalid_licence_path = tmp_path / "invalid-licence.json"
    invalid_licence_path.write_text(json.dumps(invalid_licence), encoding="utf-8")
    invalid = build_maintenance_preview(
        config,
        invalid_licence_path,
        tmp_path / "rollback",
        report=None,
        service_pid=os.getpid(),
    )
    assert "licence_invalid" in _reasons(invalid)
    without_trust = json.loads(config.read_text(encoding="utf-8"))
    without_trust["peers"][0].pop("trust")
    without_trust["peers"][0].pop("client_certificate_file")
    without_trust["peers"][0].pop("client_key_file")
    without_trust["peers"][0].pop("token_file")
    unpinned_path = tmp_path / "unpinned.json"
    unpinned_path.write_text(json.dumps(without_trust), encoding="utf-8")
    unpinned = build_maintenance_preview(
        config, unpinned_path, tmp_path / "rollback", report=None, service_pid=os.getpid()
    )
    assert "pinned_trust_missing" in _reasons(unpinned)
    without_client = json.loads(config.read_text(encoding="utf-8"))
    without_client["peers"][0].pop("client_certificate_file")
    without_client["peers"][0].pop("client_key_file")
    without_client_path = tmp_path / "without-client.json"
    without_client_path.write_text(json.dumps(without_client), encoding="utf-8")
    no_client = build_maintenance_preview(
        config,
        without_client_path,
        tmp_path / "rollback",
        report=None,
        service_pid=os.getpid(),
    )
    assert "live_probe_unavailable" in _reasons(no_client)
    assert no_client.replacement_valid is False
    with pytest.raises(ValueError, match="no PEM certificate"):
        _certificate_dates(b"not a certificate")
    empty_state = tmp_path / "empty-state"
    PeerJournal(empty_state)
    with pytest.raises(JournalIntegrityError, match="status is absent"):
        state_evidence_digest(empty_state, ())
    invalid_unit = build_maintenance_preview(
        config, config, tmp_path / "rollback", report=None, service_unit="--bad"
    )
    assert "invalid_process_reference" in _reasons(invalid_unit)
    unknown_unit = build_maintenance_preview(
        config,
        config,
        tmp_path / "rollback",
        report=None,
        service_unit="synapse-fleet-missing-f01.service",
    )
    assert _reasons(unknown_unit) & {"service_state_unavailable", "service_inactive"}


def test_preview_keeps_peer_observations_distinct(tmp_path: Path) -> None:
    """Keep stale, corrupt, revoked, lagged and unreachable probes distinguishable."""
    material = write_multihub_test_material(
        tmp_path, hub_id="hub-b", senders=("fleet-maintenance-test",), validity_days=90
    )
    licence = write_licence_material(
        tmp_path, hub_limit=2, expires_at=int(time.time()) + 90 * 86_400
    )
    token_path = tmp_path / "peer.token"
    token_path.write_text("private-token", encoding="utf-8")
    token_path.chmod(0o600)
    config = _configuration(tmp_path, material, licence, 8876)
    now = time.time()
    unhealthy = DoctorReport(
        "fleet-maintenance-test",
        now,
        None,
        [
            PeerDiagnosis(
                "hub-b",
                False,
                pending_events=None,
                journal_ok=False,
                tls_not_after=now - 1,
                clock_skew_seconds=3.0,
                peering_state="revoked",
                error="socket closed",
            )
        ],
    )
    result = build_maintenance_preview(
        config,
        config,
        tmp_path / "rollback",
        report=unhealthy,
        service_pid=os.getpid(),
        clock=lambda: now,
    )
    assert _reasons(result) >= {
        "peer_unreachable",
        "mirror_corrupt",
        "peering_not_active",
        "certificate_expired",
        "peer_clock_skew",
        "lag_unmeasured",
    }
    stale = DoctorReport("wrong-fleet", now - 121, None, unhealthy.peers)
    result = build_maintenance_preview(
        config,
        config,
        tmp_path / "rollback",
        report=stale,
        service_pid=os.getpid(),
        clock=lambda: now,
    )
    assert "live_probe_stale_or_wrong_scope" in _reasons(result)
    duplicated = DoctorReport("fleet-maintenance-test", now, None, unhealthy.peers * 2)
    result = build_maintenance_preview(
        config,
        config,
        tmp_path / "rollback",
        report=duplicated,
        service_pid=os.getpid(),
        clock=lambda: now,
    )
    assert "duplicate_peer_probe" in _reasons(result)
    absent = DoctorReport("fleet-maintenance-test", now, None, [])
    result = build_maintenance_preview(
        config,
        config,
        tmp_path / "rollback",
        report=absent,
        service_pid=os.getpid(),
        clock=lambda: now,
    )
    assert "peer_probe_missing" in _reasons(result)
    with pytest.raises(ValueError, match="choose one service"):
        build_maintenance_preview(
            config,
            config,
            tmp_path / "rollback",
            report=None,
            service_pid=os.getpid(),
            service_unit="foo.service",
        )
    with pytest.raises(ValueError, match="choose one tunnel"):
        build_maintenance_preview(
            config,
            config,
            tmp_path / "rollback",
            report=None,
            tunnel_pid=os.getpid(),
            tunnel_unit="tunnel.service",
        )
    with raises_for_invalid_argument(ValueError, match="unit scope", untyped=True):
        build_maintenance_preview(
            config,
            config,
            tmp_path / "rollback",
            report=None,
            unit_scope=cast(Literal["user", "system"], "other"),
        )
    with pytest.raises(ValueError, match="clock"):
        build_maintenance_preview(
            config, config, tmp_path / "rollback", report=None, clock=lambda: float("nan")
        )
