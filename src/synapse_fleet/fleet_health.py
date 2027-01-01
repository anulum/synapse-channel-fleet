# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — content-minimized health over retained peer mirrors
"""Aggregate Core fleet-health and partition lifecycle evidence offline.

Fleet already retains each followed hub's strict event stream.  This projection
reuses Core's authoritative local health computation for every retained mirror,
then adds the durable multi-hub partition/heal lifecycle that Core 0.99.12 made
queryable.  The report is counts-only: no hub ids, identities, task ids, paths,
messages, notes, namespace names, or event payloads leave the projection.

A mirror holds what its owner serves, so every retained row is read through
Core's public view, a row journalled raw before the owner served the view
included. The dead-letter count is measured only where a mirrored immediate
delivery receipt carries its ``dead_lettered`` flag as a bool: rows served or
stored under ``public-v2`` lack it, and they are counted apart as unmeasured
receipts, never as zero dead letters. Only the measured count moves the level.
"""

from __future__ import annotations

import json
import math
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, cast

from synapse_channel.federation_api.health import (
    build_local_fleet_health,
)
from synapse_channel.federation_api.models import (
    EventKind,
    StoredEvent,
)

from synapse_fleet.federation_trust import FederationTrust, FleetTrustError
from synapse_fleet.finite_numbers import finite_float
from synapse_fleet.fleet_config import FleetConfig, load_fleet_config
from synapse_fleet.journal_public_view import DEAD_LETTER_FLAG, viewed_events
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.pinned_transport import PinnedTransportError, pinned_connector_from_pem
from synapse_fleet.safe_input_files import UnsafeInputFileError, read_regular_file_nofollow
from synapse_fleet.sync_status import STATUS_FILE_NAME
from synapse_fleet.token_source import TokenFileSource, TokenSourceError
from synapse_fleet.wire_compatibility import parse_wire_compatibility, wire_compatibility_warnings

POLICY_VERSION = 2
"""Version of Fleet's aggregate minimisation and lifecycle contract.

Version 2 adds ``dead_letter_unmeasured_receipts`` and counts dead letters only where
a mirrored immediate receipt carries its flag.
"""


DEFAULT_MAX_STATUS_AGE_SECONDS = 300.0
"""Default freshness ceiling for the daemon's last atomic status snapshot."""


class FleetHealthError(RuntimeError):
    """Configured readiness evidence is malformed or inaccessible."""


@dataclass(frozen=True, slots=True)
class FleetHealthReport:
    """Content-minimized health across current retained peer mirrors."""

    generated_at: float
    peer_count: int
    retained_events: int
    contention_pairs: int
    expired_claims: int
    dead_lettered_messages: int
    recovered_messages: int
    dead_letter_escalations: int
    partition_events: int
    heal_events: int
    active_partitions: int
    level: str
    expected_peers: int = 0
    missing_peer_journals: int = 0
    unexpected_peer_journals: int = 0
    status_present: bool = False
    status_age_seconds: float | None = None
    stale_status: bool = False
    missing_status_peers: int = 0
    unexpected_status_peers: int = 0
    failing_status_peers: int = 0
    uncaught_up_peers: int = 0
    wire_unobserved_peers: int = 0
    wire_warning_peers: int = 0
    unpinned_peers: int = 0
    invalid_peer_inputs: int = 0
    local_identity_mismatch: bool = False
    dead_letter_unmeasured_receipts: int = 0

    def to_dict(self) -> dict[str, object]:
        """Return the stable machine-readable counts-only report."""
        return {
            "policy_version": POLICY_VERSION,
            "level": self.level,
            "generated_at": self.generated_at,
            "peer_count": self.peer_count,
            "retained_events": self.retained_events,
            "contention_pairs": self.contention_pairs,
            "expired_claims": self.expired_claims,
            "dead_lettered_messages": self.dead_lettered_messages,
            "dead_letter_unmeasured_receipts": self.dead_letter_unmeasured_receipts,
            "recovered_messages": self.recovered_messages,
            "dead_letter_escalations": self.dead_letter_escalations,
            "partition_events": self.partition_events,
            "heal_events": self.heal_events,
            "active_partitions": self.active_partitions,
            "expected_peers": self.expected_peers,
            "missing_peer_journals": self.missing_peer_journals,
            "unexpected_peer_journals": self.unexpected_peer_journals,
            "status_present": self.status_present,
            "status_age_seconds": self.status_age_seconds,
            "stale_status": self.stale_status,
            "missing_status_peers": self.missing_status_peers,
            "unexpected_status_peers": self.unexpected_status_peers,
            "failing_status_peers": self.failing_status_peers,
            "uncaught_up_peers": self.uncaught_up_peers,
            "wire_unobserved_peers": self.wire_unobserved_peers,
            "wire_warning_peers": self.wire_warning_peers,
            "unpinned_peers": self.unpinned_peers,
            "invalid_peer_inputs": self.invalid_peer_inputs,
            "local_identity_mismatch": self.local_identity_mismatch,
            "retention": "computed from current local retained peer mirrors; not persisted",
            "redaction": (
                "counts only; hub ids, identities, task ids, paths, messages, notes, "
                "namespaces, and payloads omitted"
            ),
            "telemetry": "none",
        }


def _partition_lifecycle(events: Sequence[StoredEvent]) -> tuple[int, int, int]:
    """Return partition rows, valid heal rows, and unresolved partition count."""
    partitions = 0
    heals = 0
    active: set[str] = set()
    for event in events:
        namespace = str(event.payload.get("namespace") or "").strip()
        if event.kind == EventKind.MULTIHUB_PARTITION:
            partitions += 1
            if namespace:
                active.add(namespace)
        elif event.kind == EventKind.MULTIHUB_HEAL:
            heals += 1
            if namespace and event.payload.get("observation_refreshed") is True:
                active.discard(namespace)
    return partitions, heals, len(active)


@dataclass(frozen=True, slots=True)
class _StatusReadiness:
    present: bool
    age_seconds: float | None
    stale: bool
    missing_peers: int
    unexpected_peers: int
    failing_peers: int
    uncaught_up_peers: int
    wire_unobserved_peers: int
    wire_warning_peers: int
    local_identity_mismatch: bool


def _reject_constant(value: str) -> None:
    del value
    raise FleetHealthError("status snapshot contains a non-finite number")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise FleetHealthError("status snapshot contains a duplicate field")
        result[key] = value
    return result


def _finite_number(value: object, *, label: str) -> float:
    number = finite_float(value)
    if number is None:
        raise FleetHealthError(f"{label} must be finite")
    return number


def _status_readiness(
    config: FleetConfig,
    *,
    now: float,
    max_status_age: float,
) -> _StatusReadiness:
    expected = {peer.peer_id for peer in config.peers}
    status_path = config.state_dir / STATUS_FILE_NAME
    if not status_path.exists() and not status_path.is_symlink():
        return _StatusReadiness(
            present=False,
            age_seconds=None,
            stale=True,
            missing_peers=len(expected),
            unexpected_peers=0,
            failing_peers=0,
            uncaught_up_peers=len(expected),
            wire_unobserved_peers=len(expected),
            wire_warning_peers=0,
            local_identity_mismatch=False,
        )
    try:
        raw = read_regular_file_nofollow(status_path, label="Fleet status snapshot")
        document = json.loads(
            raw,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (UnsafeInputFileError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FleetHealthError(f"Fleet status snapshot is invalid: {exc}") from None
    if not isinstance(document, dict):
        raise FleetHealthError("Fleet status snapshot must be an object")
    root = cast("dict[str, object]", document)
    local_id = root.get("local_id")
    peers = root.get("peers")
    if not isinstance(local_id, str) or not isinstance(peers, list):
        raise FleetHealthError("Fleet status snapshot is missing its identity or peer array")
    written_at = _finite_number(root.get("written_at"), label="status written_at")
    # Snapshot and readiness read one host's clock: a snapshot written after ``now``
    # means the clock moved back since, so it proves nothing about the present. Its
    # age stays negative in the report and the status counts as not current, as
    # ``doctor`` and ``ops`` rule.
    age = now - written_at
    status_ids: set[str] = set()
    failing = 0
    uncaught_up = 0
    wire_unobserved = 0
    wire_warning = 0
    for index, value in enumerate(peers):
        if not isinstance(value, dict):
            raise FleetHealthError(f"status peer entry {index} must be an object")
        peer = cast("dict[str, object]", value)
        peer_id = peer.get("peer_id")
        failures = peer.get("consecutive_failures")
        last_error = peer.get("last_error")
        caught_up = peer.get("caught_up")
        if not isinstance(peer_id, str) or not peer_id:
            raise FleetHealthError(f"status peer entry {index} has an invalid peer id")
        if peer_id in status_ids:
            raise FleetHealthError("Fleet status snapshot names one peer twice")
        if isinstance(failures, bool) or not isinstance(failures, int) or failures < 0:
            raise FleetHealthError(f"status peer entry {index} has invalid failure count")
        if last_error is not None and not isinstance(last_error, str):
            raise FleetHealthError(f"status peer entry {index} has invalid last error")
        if caught_up is not None and not isinstance(caught_up, bool):
            raise FleetHealthError(f"status peer entry {index} has invalid caught-up state")
        status_ids.add(peer_id)
        failing += int(failures > 0 or bool(last_error))
        uncaught_up += int(caught_up is not True)
        wire = parse_wire_compatibility(peer.get("wire_compatibility"))
        wire_unobserved += int(wire is None)
        wire_warning += int(bool(wire_compatibility_warnings(wire)))
    return _StatusReadiness(
        present=True,
        age_seconds=age,
        stale=age < 0 or age > max_status_age,
        missing_peers=len(expected - status_ids),
        unexpected_peers=len(status_ids - expected),
        failing_peers=failing,
        uncaught_up_peers=uncaught_up,
        wire_unobserved_peers=wire_unobserved,
        wire_warning_peers=wire_warning,
        local_identity_mismatch=local_id != config.local_id,
    )


def _peer_input_readiness(config: FleetConfig, *, now: float | None = None) -> tuple[int, int]:
    unpinned = 0
    invalid = 0
    for peer in config.peers:
        try:
            if peer.token_file is not None:
                TokenFileSource(path=peer.token_file, peer_id=peer.peer_id).read()
            if peer.trust_config is None or peer.federation_store is None:
                unpinned += 1
                continue
            trust = FederationTrust.load(
                federation_store=peer.federation_store,
                trust_config=peer.trust_config,
                client_certificate_file=peer.client_certificate_file,
                client_key_file=peer.client_key_file,
            )
            snapshot = trust.authorised_snapshot_for(peer.peer_id, now=now)
            pinned_connector_from_pem(
                snapshot.certificate_pem,
                source="configured peer certificate",
                client_certificate_pem=snapshot.client_certificate_pem,
                client_key_pem=snapshot.client_key_pem,
            )
        except (FleetTrustError, PinnedTransportError, TokenSourceError):
            invalid += 1
    return unpinned, invalid


def build_fleet_health(
    state_dir: str | Path,
    *,
    clock: Callable[[], float] = time.time,
) -> FleetHealthReport:
    """Build one offline report from every current retained peer mirror.

    Parameters
    ----------
    state_dir : str | Path
        Fleet daemon state directory.
    clock : Callable[[], float], default=time.time
        Finite epoch clock used by Core's lease-expiry assessment.

    Returns
    -------
    FleetHealthReport
        Aggregate counts and worst health level, with no content fields.

    Raises
    ------
    JournalIntegrityError
        If any retained peer journal is corrupt or cursor-inconsistent.
    ValueError
        If the supplied clock is non-finite.
    """
    generated_at = clock()
    journal = PeerJournal(state_dir, create=False)
    local_reports = []
    partition_events = 0
    heal_events = 0
    active_partitions = 0
    unmeasured = 0
    peers = journal.peers()
    for peer_id in peers:
        events = viewed_events(journal.read_events(peer_id, recover=False))
        local_reports.append(build_local_fleet_health(events, generated_at=generated_at))
        unmeasured += _unmeasured_dead_letter_receipts(events)
        partitions, heals, active = _partition_lifecycle(events)
        partition_events += partitions
        heal_events += heals
        active_partitions += active

    expired_claims = sum(report.expired_claims for report in local_reports)
    dead_letter_escalations = sum(report.dead_letter_escalations for report in local_reports)
    contention_pairs = sum(report.contention_pairs for report in local_reports)
    dead_lettered_messages = sum(report.dead_lettered_messages for report in local_reports)
    if expired_claims or dead_letter_escalations or active_partitions:
        level = "red"
    elif contention_pairs or dead_lettered_messages:
        level = "amber"
    else:
        level = "green"
    return FleetHealthReport(
        generated_at=generated_at,
        peer_count=len(peers),
        retained_events=sum(report.retained_events for report in local_reports),
        contention_pairs=contention_pairs,
        expired_claims=expired_claims,
        dead_lettered_messages=dead_lettered_messages,
        recovered_messages=sum(report.recovered_messages for report in local_reports),
        dead_letter_escalations=dead_letter_escalations,
        partition_events=partition_events,
        heal_events=heal_events,
        active_partitions=active_partitions,
        level=level,
        dead_letter_unmeasured_receipts=unmeasured,
    )


def _unmeasured_dead_letter_receipts(events: Sequence[StoredEvent]) -> int:
    """Count immediate receipts whose dead-letter flag is absent or not a bool."""
    return sum(
        1
        for event in events
        if event.kind == EventKind.DELIVERY_RECEIPT_IMMEDIATE
        and not isinstance(event.payload.get(DEAD_LETTER_FLAG), bool)
    )


def build_configured_fleet_health(
    config_path: str | Path,
    *,
    credentials_directory: Path | None = None,
    max_status_age: float = DEFAULT_MAX_STATUS_AGE_SECONDS,
    clock: Callable[[], float] = time.time,
) -> FleetHealthReport:
    """Build counts-only semantic and operational readiness from strict config."""
    if not math.isfinite(max_status_age) or max_status_age <= 0:
        raise FleetHealthError("maximum status age must be positive and finite")
    config = load_fleet_config(config_path, credentials_directory=credentials_directory)
    now = _finite_number(clock(), label="health clock")
    report = build_fleet_health(config.state_dir, clock=lambda: now)
    observed = set(PeerJournal(config.state_dir, create=False).peers())
    expected = {peer.peer_id for peer in config.peers}
    status = _status_readiness(config, now=now, max_status_age=max_status_age)
    unpinned, invalid_inputs = _peer_input_readiness(config, now=now)
    red = any(
        (
            report.level == "red",
            bool(expected - observed),
            bool(observed - expected),
            not status.present,
            status.stale,
            bool(status.missing_peers),
            bool(status.unexpected_peers),
            bool(status.failing_peers),
            status.local_identity_mismatch,
            bool(invalid_inputs),
        )
    )
    amber = any(
        (
            report.level == "amber",
            bool(status.uncaught_up_peers),
            bool(status.wire_unobserved_peers),
            bool(status.wire_warning_peers),
        )
    )
    return replace(
        report,
        level="red" if red else "amber" if amber else "green",
        expected_peers=len(expected),
        missing_peer_journals=len(expected - observed),
        unexpected_peer_journals=len(observed - expected),
        status_present=status.present,
        status_age_seconds=status.age_seconds,
        stale_status=status.stale,
        missing_status_peers=status.missing_peers,
        unexpected_status_peers=status.unexpected_peers,
        failing_status_peers=status.failing_peers,
        uncaught_up_peers=status.uncaught_up_peers,
        wire_unobserved_peers=status.wire_unobserved_peers,
        wire_warning_peers=status.wire_warning_peers,
        unpinned_peers=unpinned,
        invalid_peer_inputs=invalid_inputs,
        local_identity_mismatch=status.local_identity_mismatch,
    )


def render_fleet_health(report: FleetHealthReport) -> str:
    """Render a concise counts-only operator report."""
    return (
        f"fleet health: {report.level} policy={POLICY_VERSION} peers={report.peer_count} "
        f"events={report.retained_events} contention={report.contention_pairs} "
        f"expired_claims={report.expired_claims} "
        f"dead_letters={report.dead_lettered_messages} "
        f"unmeasured_dead_letters={report.dead_letter_unmeasured_receipts} "
        f"recoveries={report.recovered_messages} "
        f"escalations={report.dead_letter_escalations} "
        f"partitions={report.partition_events} heals={report.heal_events} "
        f"active_partitions={report.active_partitions} "
        f"expected={report.expected_peers} missing_journals={report.missing_peer_journals} "
        f"stale_status={int(report.stale_status)} failing_peers={report.failing_status_peers} "
        f"uncaught_up={report.uncaught_up_peers} wire_unobserved={report.wire_unobserved_peers} "
        f"wire_warnings={report.wire_warning_peers} invalid_inputs={report.invalid_peer_inputs}\n"
    )
