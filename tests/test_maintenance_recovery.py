# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — saved maintenance baseline input boundary
"""Reject stale, altered, or path-swapped operator baseline documents."""

from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import replace
from pathlib import Path

import pytest
from synapse_channel.federation_api.models import (
    EventKind,
    StoredEvent,
)

from licence_test_support import write_licence_material
from multihub_serving_test_support import write_multihub_test_material
from synapse_fleet.doctor import DoctorReport, PeerDiagnosis
from synapse_fleet.maintenance_recovery import (
    MaintenanceBaselineError,
    load_maintenance_baseline,
    verify_maintenance_recovery,
)
from synapse_fleet.maintenance_rollback import state_evidence_digest
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus, write_status
from synapse_fleet.wire_compatibility import WireCompatibility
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

    changes: tuple[dict[str, object], ...] = (
        {"ready_for_operator": False},
        {"replacement_valid": False},
        {"current_cursors": {"hub-b": -1}},
        {"rollback_digest": "a" * 63},
        {"schema_version": 2},
        {"findings": [{"check": "service", "state": "blocked"}]},
        {"local_id": ""},
        {"current_cursors": {}},
        {"generated_at": 10**400},
    )
    for change in changes:
        path.write_text(json.dumps(document | change), encoding="utf-8")
        with pytest.raises(MaintenanceBaselineError):
            load_maintenance_baseline(path, now=1001.0)
    path.write_text(json.dumps(document | {"generated_at": 2**53 + 1}), encoding="utf-8")
    with pytest.raises(MaintenanceBaselineError, match="invalid time"):
        load_maintenance_baseline(path, now=float(2**53))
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
    for reading in (float("inf"), 10**400):
        with pytest.raises(ValueError, match="clock"):
            verify_maintenance_recovery(
                config,
                baseline,
                tmp_path / "rollback",
                report=None,
                clock=iter([reading]).__next__,
            )


def _check_probe_window(
    config: Path, baseline: Path, rollback: Path, report: DoctorReport, now: float
) -> None:
    """Use both saved cursor positions to distinguish evidence age from progress."""
    preview = json.loads(baseline.read_text(encoding="utf-8"))
    for before, progress in ((1, "cursor_caught_up_idle"), (0, "cursor_advanced")):
        path = baseline.with_name(f"preview-{before}.json")
        preview["current_cursors"] = {"hub-b": before}
        path.write_text(json.dumps(preview), encoding="utf-8")
        for offset in (-1.0, 0.0, 0.5):
            observed_at = preview["generated_at"] + offset
            result = verify_maintenance_recovery(
                config,
                path,
                rollback,
                report=replace(report, generated_at=observed_at),
                service_pid=os.getpid(),
                clock=lambda: now,
            )
            reasons = {item.reason for item in result.findings}
            if offset > 0:
                assert result.recovered and progress in reasons
            else:
                assert not result.recovered
                assert "live_probe_not_after_baseline" in reasons
                assert "authenticated_read" not in reasons
                assert "cursor_caught_up_idle" not in reasons


def test_recovery_accepts_healthy_idle_peer_after_fresh_post_baseline_sync(
    tmp_path: Path,
) -> None:
    """An idle peer recovers only when both fresh post-baseline sync and live probe agree."""
    now = time.time()
    material = write_multihub_test_material(
        tmp_path, hub_id="hub-b", senders=("fleet-maintenance-test",), validity_days=90
    )
    licence = write_licence_material(tmp_path, hub_limit=2, expires_at=int(now) + 90 * 86_400)
    token = tmp_path / "peer.token"
    token.write_text("private-token", encoding="utf-8")
    token.chmod(0o600)
    config = _configuration(tmp_path, material, licence, 8876)
    state_dir = tmp_path / "state"
    journal = PeerJournal(state_dir)
    journal.append_events(
        "hub-b",
        [StoredEvent(seq=1, ts=now - 20.0, kind=EventKind.LEDGER_TASK, payload={"task_id": "t1"})],
    )
    wire = WireCompatibility(
        local_version=7,
        peer_version=7,
        effective_version=7,
        warning=None,
        observed_at=now - 10.0,
    )
    write_status(
        state_dir,
        SyncStatus(
            local_id="fleet-maintenance-test",
            written_at=now - 10.0,
            peers=[
                PeerSyncStatus(
                    peer_id="hub-b",
                    cursor=1,
                    last_success_at=now - 10.0,
                    consecutive_failures=0,
                    caught_up=True,
                    wire_compatibility=wire,
                )
            ],
        ),
    )
    rollback = tmp_path / "rollback"
    shutil.copytree(state_dir, rollback)
    rollback_digest = state_evidence_digest(rollback, ("hub-b",))

    baseline_time = now - 5.0
    baseline = tmp_path / "baseline.json"
    baseline.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "generated_at": baseline_time,
                "ready_for_operator": True,
                "replacement_valid": True,
                "local_id": "fleet-maintenance-test",
                "current_cursors": {"hub-b": 1},
                "rollback_digest": rollback_digest,
                "findings": [{"check": "service", "state": "ok", "reason": "service_active"}],
            }
        ),
        encoding="utf-8",
    )

    def _doctor(
        *,
        pending_events: int | None = 0,
        reachable: bool = True,
        journal_ok: bool = True,
        peering_state: str | None = "active",
        local_id: str = "fleet-maintenance-test",
        generated_at: float = now,
        peer_id: str = "hub-b",
        cursor: int = 1,
    ) -> DoctorReport:
        return DoctorReport(
            local_id=local_id,
            generated_at=generated_at,
            status_age_s=1.0,
            peers=[
                PeerDiagnosis(
                    peer_id=peer_id,
                    reachable=reachable,
                    cursor=cursor,
                    pending_events=pending_events,
                    journal_ok=journal_ok,
                    clock_skew_seconds=0.0,
                    peering_state=peering_state,
                    tls_not_after=now + 86_400.0,
                )
            ],
        )

    # 1. Pre-baseline status snapshot (no post-change sync cycle yet) stays BLOCKED.
    stale_status = verify_maintenance_recovery(
        config,
        baseline,
        rollback,
        report=_doctor(),
        service_pid=os.getpid(),
        clock=lambda: now,
    )
    assert stale_status.recovered is False
    assert ("cursor_progress", "blocked", "cursor_not_advanced") in {
        (f.check, f.state, f.reason) for f in stale_status.findings
    }

    # 2. Fresh post-baseline caught-up sync + healthy zero-pending live probe RECOVERS idle peer.
    write_status(
        state_dir,
        SyncStatus(
            local_id="fleet-maintenance-test",
            written_at=now - 1.0,
            peers=[
                PeerSyncStatus(
                    peer_id="hub-b",
                    cursor=1,
                    last_success_at=now - 1.0,
                    consecutive_failures=0,
                    caught_up=True,
                    wire_compatibility=WireCompatibility(
                        local_version=7,
                        peer_version=7,
                        effective_version=7,
                        warning=None,
                        observed_at=now - 1.0,
                    ),
                )
            ],
        ),
    )
    recovered = verify_maintenance_recovery(
        config,
        baseline,
        rollback,
        report=_doctor(),
        service_pid=os.getpid(),
        clock=lambda: now,
    )
    assert recovered.recovered is True, recovered.findings
    assert ("cursor_progress", "ok", "cursor_caught_up_idle") in {
        (f.check, f.state, f.reason) for f in recovered.findings
    }

    _check_probe_window(config, baseline, rollback, _doctor(), now)

    # 3. Any live probe defect (pending events, stale report, wrong peer, revoked peering) blocks.
    for bad_report in (
        None,
        _doctor(pending_events=1),
        _doctor(reachable=False),
        _doctor(journal_ok=False),
        _doctor(peering_state="revoked"),
        _doctor(generated_at=now - 300.0),
        _doctor(peer_id="other-peer"),
        _doctor(cursor=2),
        _doctor(local_id="other-fleet"),
    ):
        blocked = verify_maintenance_recovery(
            config,
            baseline,
            rollback,
            report=bad_report,
            service_pid=os.getpid(),
            clock=lambda: now,
        )
        assert blocked.recovered is False
        assert ("cursor_progress", "blocked", "cursor_not_advanced") in {
            (f.check, f.state, f.reason) for f in blocked.findings
        }

    # 4. Any status.json defect (not caught_up, failures, wrong local_id, missing peer, corrupt)
    #    blocks idle recovery.
    for bad_status in (
        SyncStatus(
            local_id="other-fleet",
            written_at=now - 1.0,
            peers=[
                PeerSyncStatus(peer_id="hub-b", cursor=1, last_success_at=now - 1.0, caught_up=True)
            ],
        ),
        SyncStatus(
            local_id="fleet-maintenance-test",
            written_at=now - 1.0,
            peers=[
                PeerSyncStatus(
                    peer_id="other-peer", cursor=1, last_success_at=now - 1.0, caught_up=True
                )
            ],
        ),
        SyncStatus(
            local_id="fleet-maintenance-test",
            written_at=now - 1.0,
            peers=[
                PeerSyncStatus(
                    peer_id="hub-b",
                    cursor=1,
                    last_success_at=now - 1.0,
                    consecutive_failures=1,
                    caught_up=True,
                )
            ],
        ),
        SyncStatus(
            local_id="fleet-maintenance-test",
            written_at=now - 1.0,
            peers=[
                PeerSyncStatus(
                    peer_id="hub-b", cursor=1, last_success_at=now - 1.0, caught_up=False
                )
            ],
        ),
        SyncStatus(
            local_id="fleet-maintenance-test",
            written_at=now - 1.0,
            peers=[
                PeerSyncStatus(
                    peer_id="hub-b", cursor=1, last_success_at=now - 30.0, caught_up=True
                )
            ],
        ),
        SyncStatus(
            local_id="fleet-maintenance-test",
            written_at=now - 1.0,
            peers=[
                PeerSyncStatus(peer_id="hub-b", cursor=2, last_success_at=now - 1.0, caught_up=True)
            ],
        ),
        SyncStatus(
            local_id="fleet-maintenance-test",
            written_at=now - 10.0,
            peers=[
                PeerSyncStatus(peer_id="hub-b", cursor=1, last_success_at=now - 1.0, caught_up=True)
            ],
        ),
    ):
        write_status(state_dir, bad_status)
        blocked_status = verify_maintenance_recovery(
            config,
            baseline,
            rollback,
            report=_doctor(),
            service_pid=os.getpid(),
            clock=lambda: now,
        )
        assert ("cursor_progress", "blocked", "cursor_not_advanced") in {
            (f.check, f.state, f.reason) for f in blocked_status.findings
        }

    status = json.loads((state_dir / "status.json").read_text(encoding="utf-8"))
    status["peers"][0].update(cursor=1, caught_up=True, consecutive_failures=0)
    status["peers"][0]["last_success_at"] = 10**400
    (state_dir / "status.json").write_text(json.dumps(status), encoding="utf-8")
    beyond_a_float = verify_maintenance_recovery(
        config, baseline, rollback, report=_doctor(), service_pid=os.getpid(), clock=lambda: now
    )
    assert "cursor_not_advanced" in {item.reason for item in beyond_a_float.findings}

    invalid_peers = {"local_id": "fleet-maintenance-test", "written_at": now, "peers": {}}
    (state_dir / "status.json").write_text(json.dumps(invalid_peers), encoding="utf-8")
    malformed = verify_maintenance_recovery(
        config, baseline, rollback, report=_doctor(), service_pid=os.getpid(), clock=lambda: now
    )
    assert not malformed.recovered
    assert "cursor_not_advanced" in {item.reason for item in malformed.findings}

    (state_dir / "status.json").write_text("{corrupt", encoding="utf-8")
    corrupt_res = verify_maintenance_recovery(
        config,
        baseline,
        rollback,
        report=_doctor(),
        service_pid=os.getpid(),
        clock=lambda: now,
    )
    assert ("cursor_progress", "blocked", "cursor_not_advanced") in {
        (f.check, f.state, f.reason) for f in corrupt_res.findings
    }
