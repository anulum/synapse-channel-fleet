# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub partition-drill offline proof
"""Compose the four phase receipts into one strict offline verdict."""

from __future__ import annotations

import argparse
import math
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from dependency_evidence_io import read_document
    from partition_drill_contract import (
        SCHEMA_VERSION,
        _exact_int,
        _finite,
        _mapping,
        _semantic_view,
        _text,
    )
    from partition_drill_io import PartitionEvidenceError, sha256_file
else:
    from dependency_evidence_io import read_document
    from partition_drill_contract import (
        SCHEMA_VERSION,
        _exact_int,
        _finite,
        _mapping,
        _semantic_view,
        _text,
    )
    from partition_drill_io import PartitionEvidenceError, sha256_file


def _receipt(path: str, expected_phase: str) -> Mapping[str, object]:
    document = read_document(path)
    if document.get("schema_version") != SCHEMA_VERSION:
        raise PartitionEvidenceError(f"{expected_phase} receipt schema is unsupported")
    if document.get("phase") != expected_phase:
        raise PartitionEvidenceError(f"expected {expected_phase} receipt")
    return document


def _parse_skew(values: Sequence[str], hubs: set[str], threshold: float) -> dict[str, object]:
    measurements: dict[str, float] = {}
    for value in values:
        hub, separator, raw = value.partition("=")
        if not separator or not hub or hub in measurements:
            raise PartitionEvidenceError("clock skew must use each HUB=SECONDS exactly once")
        try:
            measurement = float(raw)
        except ValueError:
            raise PartitionEvidenceError("clock skew must be finite HUB=SECONDS") from None
        if not math.isfinite(measurement):
            raise PartitionEvidenceError("clock skew must be finite HUB=SECONDS")
        measurements[hub] = measurement
    if set(measurements) != hubs:
        raise PartitionEvidenceError("clock-skew evidence must name exactly both hubs")
    warnings = [hub for hub, value in sorted(measurements.items()) if abs(value) > threshold]
    if warnings:
        raise PartitionEvidenceError("clock skew exceeds the warning threshold")
    return {"measurements": measurements, "warning_threshold_seconds": threshold, "warnings": []}


def build_offline_evidence(args: argparse.Namespace) -> dict[str, object]:
    """Validate all phase receipts and return the offline proof verdict.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed phase-receipt paths and clock-skew observations.

    Returns
    -------
    dict[str, object]
        Strict-JSON-shaped pass verdict.

    Raises
    ------
    PartitionEvidenceError
        If any receipt or cross-phase invariant is insufficient.
    """
    baseline = _receipt(args.baseline, "baseline")
    peer_release = _receipt(args.peer_release, "peer-release")
    partition = _receipt(args.partition, "partition")
    heal = _receipt(args.heal, "heal")
    receipts = (baseline, peer_release, partition, heal)
    shared_fields = (
        "run_id",
        "namespace",
        "edge_hub_id",
        "peer_hub_id",
        "core_version",
        "fleet_version",
        "peer_name",
        "tasks",
    )
    for field in shared_fields:
        if any(receipt.get(field) != baseline.get(field) for receipt in receipts[1:]):
            raise PartitionEvidenceError(f"phase receipts disagree on {field}")
    for receipt in (partition, heal):
        if receipt.get("edge_name") != baseline.get("edge_name"):
            raise PartitionEvidenceError("edge identity changed between phases")
    config_digest = _text(baseline.get("config_sha256"), "baseline config digest")
    if (
        partition.get("config_sha256") != config_digest
        or heal.get("config_sha256") != config_digest
    ):
        raise PartitionEvidenceError("Fleet config changed across edge phases")

    edge_hub = _text(baseline.get("edge_hub_id"), "edge hub id")
    peer_hub = _text(baseline.get("peer_hub_id"), "peer hub id")
    threshold = _finite(args.skew_warn_seconds, "clock warning threshold")
    if threshold < 0:
        raise PartitionEvidenceError("clock warning threshold must be non-negative")
    clock_skew = _parse_skew(args.clock_skew, {edge_hub, peer_hub}, threshold)
    measurements = _mapping(clock_skew["measurements"], "clock measurements")
    corrected = []
    for receipt in receipts:
        hub = peer_hub if receipt.get("phase") == "peer-release" else edge_hub
        corrected.append(
            _finite(receipt.get("recorded_at"), f"{receipt.get('phase')} recorded_at")
            - _finite(measurements.get(hub), f"{hub} clock skew")
        )
    if corrected != sorted(corrected):
        raise PartitionEvidenceError("clock-corrected phase receipts are out of order")

    baseline_sync = _mapping(baseline.get("sync"), "baseline sync")
    partition_sync = _mapping(partition.get("sync"), "partition sync")
    heal_sync = _mapping(heal.get("sync"), "heal sync")
    settled_sync = _mapping(heal.get("settled_sync"), "settled sync")
    baseline_peer = _mapping(baseline_sync.get("peer"), "baseline peer")
    partition_peer = _mapping(partition_sync.get("peer"), "partition peer")
    heal_peer = _mapping(heal_sync.get("peer"), "heal peer")
    settled_peer = _mapping(settled_sync.get("peer"), "settled peer")
    if partition_peer.get("cursor") != baseline_peer.get("cursor"):
        raise PartitionEvidenceError("partition advanced the mirrored cursor")
    if _semantic_view(_mapping(baseline.get("observed"), "baseline observed")) != _semantic_view(
        _mapping(partition.get("observed"), "partition observed")
    ):
        raise PartitionEvidenceError("observed state did not freeze during the partition")
    baseline_cursor = _exact_int(baseline_peer.get("cursor"), "baseline cursor")
    healed_cursor = _exact_int(heal_peer.get("cursor"), "healed cursor")
    if healed_cursor <= baseline_cursor:
        raise PartitionEvidenceError("heal did not import the peer release")
    if settled_peer.get("cursor") != healed_cursor:
        raise PartitionEvidenceError("settled heal cursor is not idempotent")
    if _semantic_view(_mapping(heal.get("observed"), "heal observed")) != _semantic_view(
        _mapping(heal.get("settled_observed"), "settled observed")
    ):
        raise PartitionEvidenceError("settled heal view is not deterministic")

    evidence_paths = {
        "baseline": args.baseline,
        "peer-release": args.peer_release,
        "partition": args.partition,
        "heal": args.heal,
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "verdict": "pass",
        "run_id": baseline.get("run_id"),
        "namespace": baseline.get("namespace"),
        "edge_hub_id": edge_hub,
        "peer_hub_id": peer_hub,
        "core_version": baseline.get("core_version"),
        "fleet_version": baseline.get("fleet_version"),
        "config_sha256": config_digest,
        "baseline_cursor": baseline_cursor,
        "partition_cursor": partition_peer.get("cursor"),
        "healed_cursor": healed_cursor,
        "settled_cursor": settled_peer.get("cursor"),
        "partition_failure": partition_peer.get("last_error"),
        "clock_skew": clock_skew,
        "evidence_sha256": {phase: sha256_file(path) for phase, path in evidence_paths.items()},
        "claims": {
            "retained_contest_refused_during_link_loss": True,
            "observed_semantic_view_froze": True,
            "peer_release_merged_after_heal": True,
            "second_heal_merge_was_idempotent": True,
            "physical_host_separation_proven": False,
        },
        "boundaries": [
            "the contest was observed before the link was removed",
            "a disconnected hub cannot discover a new post-disconnect contest",
            "the Fleet observed view is advisory and grants no authority",
            "host labels and receipts do not prove physical separation",
        ],
    }
