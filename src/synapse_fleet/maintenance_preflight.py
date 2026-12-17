# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — nonmutating maintenance evidence and replacement validation
"""Check a Fleet replacement before a working daemon enters maintenance.

The preview reads operator material, retained journals, and live probe results.
It never stops a service, changes trust, copies state, or installs a replacement.
Every failed or unavailable input remains a separate finding so an inactive
bounded test cannot masquerade as certificate or replication health.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from synapse_fleet.doctor import DoctorReport
from synapse_fleet.fleet_config import FleetConfig, FleetConfigError, load_fleet_config
from synapse_fleet.fleet_health import FleetHealthError, build_configured_fleet_health
from synapse_fleet.maintenance_dependencies import _dependency_finding, _validate_dependency_options
from synapse_fleet.maintenance_material import _material_findings
from synapse_fleet.maintenance_report import MaintenanceFinding, MaintenanceReport
from synapse_fleet.maintenance_rollback import _rollback_finding, state_evidence_digest
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal
from synapse_fleet.sync_status import read_status


def _peer_findings(
    report: DoctorReport | None, config: FleetConfig, *, now: float
) -> list[MaintenanceFinding]:
    """Classify live authenticated probes separately from retained sync state."""
    if report is None:
        return [MaintenanceFinding("peer_probe", "unknown", "live_probe_unavailable")]
    if report.local_id != config.local_id or not (0 <= now - report.generated_at <= 120):
        return [MaintenanceFinding("peer_probe", "blocked", "live_probe_stale_or_wrong_scope")]
    if len({peer.peer_id for peer in report.peers}) != len(report.peers):
        return [MaintenanceFinding("peer_probe", "blocked", "duplicate_peer_probe")]
    findings: list[MaintenanceFinding] = []
    by_peer = {peer.peer_id: peer for peer in report.peers}
    for peer in config.peers:
        diagnosis = by_peer.get(peer.peer_id)
        if diagnosis is None:
            findings.append(
                MaintenanceFinding("peer_probe", "blocked", "peer_probe_missing", peer.peer_id)
            )
            continue
        if not diagnosis.reachable:
            reason = (
                "authentication_failed"
                if diagnosis.failure_kind == "authentication"
                else "peer_unreachable"
            )
            findings.append(MaintenanceFinding("peer_probe", "blocked", reason, peer.peer_id))
        else:
            findings.append(
                MaintenanceFinding("peer_probe", "ok", "authenticated_read", peer.peer_id)
            )
        if not diagnosis.journal_ok:
            findings.append(MaintenanceFinding("mirror", "blocked", "mirror_corrupt", peer.peer_id))
        if diagnosis.peering_state is not None and diagnosis.peering_state != "active":
            findings.append(
                MaintenanceFinding("peering", "blocked", "peering_not_active", peer.peer_id)
            )
        if diagnosis.tls_not_after is not None and diagnosis.tls_not_after <= report.generated_at:
            findings.append(
                MaintenanceFinding(
                    "live_certificate", "blocked", "certificate_expired", peer.peer_id
                )
            )
        if diagnosis.clock_skew_seconds is None:
            findings.append(
                MaintenanceFinding("clock", "unknown", "peer_clock_unmeasured", peer.peer_id)
            )
        elif abs(diagnosis.clock_skew_seconds) > 2.0:
            findings.append(MaintenanceFinding("clock", "blocked", "peer_clock_skew", peer.peer_id))
        else:
            findings.append(
                MaintenanceFinding("clock", "ok", "peer_clock_within_limit", peer.peer_id)
            )
        if diagnosis.pending_events is None:
            findings.append(
                MaintenanceFinding("replication", "unknown", "lag_unmeasured", peer.peer_id)
            )
        elif diagnosis.pending_events:
            findings.append(
                MaintenanceFinding("replication", "blocked", "replication_lag", peer.peer_id)
            )
        else:
            findings.append(
                MaintenanceFinding("replication", "ok", "cursor_caught_up", peer.peer_id)
            )
    return findings


def build_maintenance_preview(
    config_path: str | Path,
    replacement_path: str | Path,
    rollback_dir: str | Path,
    *,
    report: DoctorReport | None,
    replacement_report: DoctorReport | None = None,
    service_pid: int | None = None,
    service_unit: str | None = None,
    tunnel_pid: int | None = None,
    tunnel_unit: str | None = None,
    unit_scope: Literal["user", "system"] = "system",
    capped_until: float | None = None,
    clock: Callable[[], float] = time.time,
) -> MaintenanceReport:
    """Compose one fail-closed, nonmutating current and replacement review.

    Parameters
    ----------
    config_path : str | Path
        Existing strict Fleet configuration document.
    replacement_path : str | Path
        Proposed strict Fleet configuration document.
    rollback_dir : str | Path
        Separate, already captured retained state mirror for rollback.
    report : DoctorReport | None
        Current live authenticated peer diagnosis, or ``None`` when unavailable.
    replacement_report : DoctorReport | None, default=None
        Live authenticated diagnosis using the proposed credentials and trust.
    service_pid : int | None, default=None
        Exact local process id of the Fleet service, for service-equivalent
        local checks.
    service_unit : str | None, default=None
        Exact systemd unit name of the Fleet service, for read-only production
        checks.
    tunnel_pid : int | None, default=None
        Exact local process id of the tunnel, for service-equivalent local
        checks.
    tunnel_unit : str | None, default=None
        Exact systemd unit name of the tunnel, for read-only production checks.
    unit_scope : Literal["user", "system"], default="system"
        Scope of any supplied systemd units.
    capped_until : float | None, default=None
        Operator-declared end of a bounded test; an inactive service remains blocked.
    clock : Callable[[], float], default=time.time
        Finite UNIX epoch clock sampled once for the review.

    Returns
    -------
    MaintenanceReport
        Evidence and distinct diagnostic findings. No operational mutation occurs.

    Raises
    ------
    ValueError
        If the clock returns a reading that is not finite.
    """
    now = clock()
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        raise ValueError("maintenance clock must be finite")
    _validate_dependency_options(
        service_pid=service_pid,
        service_unit=service_unit,
        tunnel_pid=tunnel_pid,
        tunnel_unit=tunnel_unit,
        unit_scope=unit_scope,
    )
    findings: list[MaintenanceFinding] = []
    try:
        current = load_fleet_config(config_path)
    except FleetConfigError:
        return MaintenanceReport(
            float(now),
            None,
            (MaintenanceFinding("current_config", "blocked", "config_invalid"),),
            (),
            False,
        )
    findings.append(MaintenanceFinding("current_config", "ok", "config_valid"))
    replacement: FleetConfig | None = None
    try:
        replacement = load_fleet_config(replacement_path)
    except FleetConfigError:
        findings.append(MaintenanceFinding("replacement_config", "blocked", "config_invalid"))
    if replacement is not None:
        same_identity = replacement.local_id == current.local_id
        same_state = replacement.state_dir == current.state_dir
        same_peers = {peer.peer_id for peer in replacement.peers} == {
            peer.peer_id for peer in current.peers
        }
        findings.append(
            MaintenanceFinding(
                "replacement_config",
                "ok" if same_identity and same_state and same_peers else "blocked",
                "replacement_bound"
                if same_identity and same_state and same_peers
                else "replacement_scope_changed",
            )
        )
    findings.extend(_material_findings(current, float(now), label="current"))
    if replacement is not None:
        findings.extend(_material_findings(replacement, float(now), label="replacement"))
    findings.append(
        _dependency_finding(
            "service",
            pid=service_pid,
            unit=service_unit,
            scope=unit_scope,
            now=float(now),
            capped_until=capped_until,
        )
    )
    if tunnel_pid is not None or tunnel_unit is not None:
        findings.append(
            _dependency_finding(
                "tunnel", pid=tunnel_pid, unit=tunnel_unit, scope=unit_scope, now=float(now)
            )
        )
    rollback_path = Path(rollback_dir).expanduser()
    rollback_finding = _rollback_finding(current, rollback_path)
    findings.append(rollback_finding)
    rollback_digest: str | None = None
    if rollback_finding.state == "ok":
        try:
            rollback_digest = state_evidence_digest(
                rollback_path, tuple(peer.peer_id for peer in current.peers)
            )
        except (JournalIntegrityError, OSError, ValueError):
            findings.append(
                MaintenanceFinding("rollback_digest", "blocked", "rollback_unverifiable")
            )
    try:
        health = build_configured_fleet_health(config_path, clock=lambda: float(now))
    except (FleetConfigError, FleetHealthError, JournalIntegrityError, ValueError):
        findings.append(MaintenanceFinding("retained_health", "blocked", "retained_state_invalid"))
    else:
        findings.append(
            MaintenanceFinding(
                "retained_health",
                "ok" if health.level == "green" else "blocked",
                "retained_state_green" if health.level == "green" else "retained_state_not_ready",
            )
        )
    findings.extend(_peer_findings(report, current, now=float(now)))
    if replacement is not None:
        findings.extend(
            MaintenanceFinding(f"replacement_{item.check}", item.state, item.reason, item.peer_id)
            for item in _peer_findings(replacement_report, replacement, now=float(now))
        )
    try:
        status = read_status(current.state_dir)
        cursors = tuple(
            sorted(
                (peer.peer_id, PeerJournal(current.state_dir, create=False).cursor(peer.peer_id))
                for peer in current.peers
            )
        )
    except (JournalIntegrityError, OSError, ValueError):
        status = None
        cursors = ()
        findings.append(MaintenanceFinding("cursor_baseline", "blocked", "cursor_unverifiable"))
    else:
        findings.append(
            MaintenanceFinding(
                "cursor_baseline",
                "ok" if status is not None else "blocked",
                "cursor_recorded" if status is not None else "status_missing",
            )
        )
    replacement_valid = replacement is not None and all(
        item.state == "ok" for item in findings if item.check.startswith("replacement_")
    )
    return MaintenanceReport(
        float(now), current.local_id, tuple(findings), cursors, replacement_valid, rollback_digest
    )
