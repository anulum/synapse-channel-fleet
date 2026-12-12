# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — post-change authenticated recovery evidence
"""Verify retained rollback custody and fresh cursor progress after a change."""

from __future__ import annotations

import json
import math
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, cast

from synapse_fleet.doctor import DoctorReport
from synapse_fleet.fleet_config import FleetConfigError, load_fleet_config
from synapse_fleet.fleet_health import FleetHealthError, build_configured_fleet_health
from synapse_fleet.maintenance_dependencies import _dependency_finding, _validate_dependency_options
from synapse_fleet.maintenance_material import _material_findings
from synapse_fleet.maintenance_preflight import _peer_findings
from synapse_fleet.maintenance_report import MaintenanceFinding
from synapse_fleet.maintenance_rollback import state_evidence_digest
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal
from synapse_fleet.safe_input_files import UnsafeInputFileError, read_regular_file_nofollow
from synapse_fleet.sync_status import read_status

MAX_BASELINE_BYTES = 65_536
MAX_BASELINE_AGE_SECONDS = 14_400.0


class MaintenanceBaselineError(RuntimeError):
    """A stored preview is malformed, stale, or does not authorise comparison."""


@dataclass(frozen=True, slots=True)
class MaintenanceBaseline:
    """Minimal verified projection of a saved ready preview."""

    generated_at: float
    local_id: str
    cursors: dict[str, int]
    rollback_digest: str


@dataclass(frozen=True, slots=True)
class RecoveryReport:
    """Distinct post-change findings and current cursor measurements."""

    generated_at: float
    findings: tuple[MaintenanceFinding, ...]
    current_cursors: tuple[tuple[str, int], ...]

    @property
    def recovered(self) -> bool:
        """Require every post-change observation and rollback proof to pass."""
        return bool(self.findings) and all(item.state == "ok" for item in self.findings)

    def to_dict(self) -> dict[str, object]:
        """Return the bounded operator-facing recovery verdict."""
        return {
            "schema_version": 1,
            "generated_at": self.generated_at,
            "recovered": self.recovered,
            "current_cursors": dict(self.current_cursors),
            "findings": [item.to_dict() for item in self.findings],
        }


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Refuse duplicate JSON fields in an operator-provided baseline."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise MaintenanceBaselineError("maintenance baseline has duplicate fields")
        result[key] = value
    return result


def load_maintenance_baseline(path: str | Path, *, now: float) -> MaintenanceBaseline:
    """Read a fresh, ready preview without following any path symlink."""
    try:
        raw = read_regular_file_nofollow(
            Path(path).expanduser(), label="maintenance baseline", max_bytes=MAX_BASELINE_BYTES
        )
        document: object = json.loads(raw, object_pairs_hook=_unique_object)
    except (UnsafeInputFileError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MaintenanceBaselineError("maintenance baseline unreadable or invalid") from exc
    if not isinstance(document, dict):
        raise MaintenanceBaselineError("maintenance baseline must be an object")
    source = cast("dict[str, object]", document)
    if source.get("schema_version") != 1:
        raise MaintenanceBaselineError("maintenance baseline schema unsupported")
    if source.get("ready_for_operator") is not True or source.get("replacement_valid") is not True:
        raise MaintenanceBaselineError("maintenance baseline did not admit a change")
    raw_findings = source.get("findings")
    if (
        not isinstance(raw_findings, list)
        or not raw_findings
        or any(not isinstance(item, dict) or item.get("state") != "ok" for item in raw_findings)
    ):
        raise MaintenanceBaselineError("maintenance baseline findings are not all ready")
    generated = source.get("generated_at")
    if (
        isinstance(generated, bool)
        or not isinstance(generated, (int, float))
        or not math.isfinite(generated)
        or generated > now
        or now - generated > MAX_BASELINE_AGE_SECONDS
    ):
        raise MaintenanceBaselineError("maintenance baseline is stale or has invalid time")
    local_id = source.get("local_id")
    raw_cursors = source.get("current_cursors")
    digest = source.get("rollback_digest")
    if not isinstance(local_id, str) or not local_id:
        raise MaintenanceBaselineError("maintenance baseline has invalid local identity")
    if not isinstance(raw_cursors, dict) or not raw_cursors:
        raise MaintenanceBaselineError("maintenance baseline has no peer cursors")
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or any(c not in "0123456789abcdef" for c in digest)
    ):
        raise MaintenanceBaselineError("maintenance baseline has no rollback digest")
    cursors: dict[str, int] = {}
    for peer_id, cursor in raw_cursors.items():
        if (
            not isinstance(peer_id, str)
            or not peer_id
            or isinstance(cursor, bool)
            or not isinstance(cursor, int)
            or cursor < 0
        ):
            raise MaintenanceBaselineError("maintenance baseline has invalid peer cursor")
        cursors[peer_id] = cursor
    return MaintenanceBaseline(float(generated), local_id, cursors, digest)


def _fresh_status_rows(
    state_dir: Path, *, local_id: str, baseline: MaintenanceBaseline, now: float
) -> dict[str, dict[str, object]]:
    """Index one validated, post-baseline snapshot for the configured fleet."""
    try:
        status = read_status(state_dir)
    except (JournalIntegrityError, OSError, ValueError):
        return {}
    if status is None or status.get("local_id") != local_id:
        return {}
    written_at = status.get("written_at")
    if (
        isinstance(written_at, bool)
        or not isinstance(written_at, (int, float))
        or not math.isfinite(written_at)
        or float(written_at) <= baseline.generated_at
        or float(written_at) > now
    ):
        return {}
    # read_status validates the peer array, row types and unique string identifiers.
    peers = cast("list[dict[str, object]]", status["peers"])
    return {cast("str", row["peer_id"]): row for row in peers}


def _fresh_idle_peer_verified(
    peer_id: str,
    *,
    cursor: int,
    baseline: MaintenanceBaseline,
    peer_row: dict[str, object] | None,
    report: DoctorReport | None,
    local_id: str,
    now: float,
) -> bool:
    """Return whether an unchanged cursor is proven healthy on an idle peer.

    Requires both a fresh post-baseline caught-up sync cycle recorded in
    ``status.json`` and a fresh live doctor probe confirming reachability,
    healthy mirror state, active peering, and zero pending remote events.
    """
    if peer_row is None:
        return False
    last_success = peer_row.get("last_success_at")
    if (
        peer_row.get("cursor") != cursor
        or peer_row.get("consecutive_failures") != 0
        or peer_row.get("caught_up") is not True
        or isinstance(last_success, bool)
        or not isinstance(last_success, (int, float))
        or not math.isfinite(last_success)
        or float(last_success) <= baseline.generated_at
        or float(last_success) > now
    ):
        return False
    if (
        report is None
        or report.local_id != local_id
        or not (0.0 <= now - report.generated_at <= 120.0)
    ):
        return False
    diagnosis = next((item for item in report.peers if item.peer_id == peer_id), None)
    if diagnosis is None:
        return False
    return (
        diagnosis.reachable
        and diagnosis.journal_ok
        and diagnosis.cursor == cursor
        and diagnosis.pending_events == 0
        and diagnosis.peering_state in (None, "active")
    )


def verify_maintenance_recovery(
    config_path: str | Path,
    baseline_path: str | Path,
    rollback_dir: str | Path,
    *,
    report: DoctorReport | None,
    service_pid: int | None = None,
    service_unit: str | None = None,
    tunnel_pid: int | None = None,
    tunnel_unit: str | None = None,
    unit_scope: Literal["user", "system"] = "system",
    clock: Callable[[], float] = time.time,
) -> RecoveryReport:
    """Require a post-baseline probe and either cursor progress or a verified idle sync.

    Supply at most one PID or exact systemd unit name per dependency.
    Conflicting references or an unsupported unit scope raise ValueError
    before the saved preview, configuration or rollback state is read.
    """
    now = clock()
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        raise ValueError("maintenance recovery clock must be finite")
    _validate_dependency_options(
        service_pid=service_pid,
        service_unit=service_unit,
        tunnel_pid=tunnel_pid,
        tunnel_unit=tunnel_unit,
        unit_scope=unit_scope,
    )
    baseline = load_maintenance_baseline(baseline_path, now=float(now))
    findings: list[MaintenanceFinding] = []
    try:
        config = load_fleet_config(config_path)
    except FleetConfigError:
        return RecoveryReport(
            float(now), (MaintenanceFinding("config", "blocked", "config_invalid"),), ()
        )
    if baseline.local_id != config.local_id or set(baseline.cursors) != {
        peer.peer_id for peer in config.peers
    }:
        findings.append(MaintenanceFinding("baseline", "blocked", "baseline_scope_changed"))
    else:
        findings.append(MaintenanceFinding("baseline", "ok", "baseline_scope_bound"))
    try:
        digest = state_evidence_digest(
            Path(rollback_dir).expanduser(), tuple(peer.peer_id for peer in config.peers)
        )
    except (JournalIntegrityError, OSError, ValueError):
        digest = None
    findings.append(
        MaintenanceFinding(
            "rollback",
            "ok" if digest == baseline.rollback_digest else "blocked",
            "rollback_preserved" if digest == baseline.rollback_digest else "rollback_changed",
        )
    )
    findings.extend(_material_findings(config, float(now), label="current"))
    findings.append(
        _dependency_finding(
            "service", pid=service_pid, unit=service_unit, scope=unit_scope, now=float(now)
        )
    )
    if tunnel_pid is not None or tunnel_unit is not None:
        findings.append(
            _dependency_finding(
                "tunnel", pid=tunnel_pid, unit=tunnel_unit, scope=unit_scope, now=float(now)
            )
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
    if report is not None and report.generated_at <= baseline.generated_at:
        findings.append(
            MaintenanceFinding("peer_probe", "blocked", "live_probe_not_after_baseline")
        )
        report = None
    else:
        findings.extend(_peer_findings(report, config, now=float(now)))
    rows = _fresh_status_rows(
        config.state_dir, local_id=config.local_id, baseline=baseline, now=float(now)
    )
    journal = PeerJournal(config.state_dir, create=False)
    current_cursors: list[tuple[str, int]] = []
    for peer in config.peers:
        try:
            cursor = journal.cursor(peer.peer_id)
        except (JournalIntegrityError, OSError, ValueError):
            findings.append(
                MaintenanceFinding(
                    "cursor_progress", "blocked", "cursor_unverifiable", peer.peer_id
                )
            )
            continue
        current_cursors.append((peer.peer_id, cursor))
        before = baseline.cursors.get(peer.peer_id)
        if before is not None and cursor > before:
            state: Literal["ok", "blocked"] = "ok"
            reason = "cursor_advanced"
        elif (
            before is not None
            and cursor == before
            and _fresh_idle_peer_verified(
                peer.peer_id,
                cursor=cursor,
                baseline=baseline,
                peer_row=rows.get(peer.peer_id),
                report=report,
                local_id=config.local_id,
                now=float(now),
            )
        ):
            state = "ok"
            reason = "cursor_caught_up_idle"
        else:
            state = "blocked"
            reason = "cursor_not_advanced"
        findings.append(MaintenanceFinding("cursor_progress", state, reason, peer.peer_id))
    return RecoveryReport(float(now), tuple(findings), tuple(sorted(current_cursors)))
