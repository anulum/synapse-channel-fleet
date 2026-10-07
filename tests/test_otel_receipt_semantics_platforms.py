# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — public receipt publication invariants
"""Reject inconsistent semantic evidence before creating an export receipt."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from synapse_channel.core.merkle import build_root

from otel_test_support import (
    COLLECTOR_BASE,
    NOW,
    TRACE_ENDPOINT,
    sample_batch,
    sample_receipt,
    sample_snapshot,
)
from synapse_fleet.journal_atomic import ensure_owner_directory
from synapse_fleet.otel_privacy import OtelAttributeProfile
from synapse_fleet.otel_receipt import (
    HubExportEvidence,
    ReceiptIntegrityError,
    build_export_receipt,
)
from synapse_fleet.otel_receipt_io import read_export_receipt, write_export_receipt


@pytest.mark.parametrize("schema", [True, 1.0, 2.0, [], {}, 99])
def test_public_writer_refuses_noninteger_schema_before_publication(
    tmp_path: Path, schema: int
) -> None:
    """Supply invalid runtime schemas through pytest and refuse their publication."""
    root = tmp_path / "schema"
    ensure_owner_directory(root, label="owned semantic receipt test")
    receipt = sample_receipt(root / "state")
    candidate = replace(
        receipt, schema_version=schema, attribute_profile=OtelAttributeProfile.DIAGNOSTIC
    )
    target = root / "rejected.json"
    with pytest.raises(ReceiptIntegrityError, match="schema version"):
        write_export_receipt(target, candidate)
    assert not target.exists()
    accepted = write_export_receipt(root / "accepted.json", receipt)
    assert read_export_receipt(accepted) == receipt


@pytest.mark.parametrize(
    ("case", "message"),
    [
        ("legacy", "legacy receipt"),
        ("spans", "must be positive"),
        ("traces", "must be positive"),
        ("graph", "must be positive"),
        ("skipped", "declared task traces"),
        ("span-total", "event spans plus task roots"),
        ("hub-total", "retained hub event total"),
        ("physical", "must remain false"),
        ("visualisation", "must remain false"),
    ],
)
def test_public_writer_refuses_inconsistent_evidence_before_publication(
    tmp_path: Path, case: str, message: str
) -> None:
    """Keep cross-field and proof-claim failures from producing a receipt file."""
    root = tmp_path / "evidence"
    ensure_owner_directory(root, label="owned receipt evidence test")
    receipt = sample_receipt(root / "state")
    candidate = replace(
        receipt,
        schema_version=1 if case == "legacy" else 2,
        span_count=0
        if case == "spans"
        else 8
        if case == "span-total"
        else 10
        if case == "hub-total"
        else receipt.span_count,
        trace_count=0 if case == "traces" else receipt.trace_count,
        graph_event_count=0
        if case == "graph"
        else 8
        if case == "hub-total"
        else receipt.graph_event_count,
        skipped_events=7 if case == "skipped" else receipt.skipped_events,
        physical_host_separation_proven=case == "physical",
        collector_visualisation_proven=case == "visualisation",
    )
    target = root / "rejected.json"
    with pytest.raises(ReceiptIntegrityError, match=message):
        write_export_receipt(target, candidate)
    assert not target.exists()
    accepted = write_export_receipt(root / "accepted.json", receipt)
    assert read_export_receipt(accepted) == receipt


@pytest.mark.parametrize(
    ("case", "message"),
    [
        ("blank", "non-blank string"),
        ("success", "timestamps are inconsistent"),
        ("status", "timestamps are inconsistent"),
        ("empty", "empty receipt hub"),
        ("first", "sequence range"),
        ("last", "sequence range"),
        ("cursor", "sequence range"),
    ],
)
def test_public_writer_refuses_inconsistent_hub_evidence(
    tmp_path: Path, case: str, message: str
) -> None:
    """Validate actual semantic hub rows before publishing their evidence."""
    root = tmp_path / "hub-evidence"
    ensure_owner_directory(root, label="owned hub evidence test")
    receipt = sample_receipt(root / "state")
    original_hub = receipt.hubs[0]
    hub = replace(
        original_hub,
        hub_id=" " if case == "blank" else original_hub.hub_id,
        last_success_at=10_001.0 if case == "success" else original_hub.last_success_at,
        status_written_at=10_001.0 if case == "status" else original_hub.status_written_at,
        event_count=0 if case == "empty" else original_hub.event_count,
        first_seq=2 if case == "first" else original_hub.first_seq,
        last_seq=3 if case == "last" else original_hub.last_seq,
        cursor=3 if case == "cursor" else original_hub.cursor,
    )
    candidate = replace(receipt, hubs=(hub, receipt.hubs[1]))
    target = root / "rejected.json"
    with pytest.raises(ReceiptIntegrityError, match=message):
        write_export_receipt(target, candidate)
    assert not target.exists()
    accepted = write_export_receipt(root / "accepted.json", receipt)
    assert read_export_receipt(accepted) == receipt


@pytest.mark.parametrize("duplicate", [False, True])
def test_public_writer_requires_sorted_unique_hubs(tmp_path: Path, duplicate: bool) -> None:
    """Refuse both reordered and repeated real hub rows without publishing them."""
    root = tmp_path / "hub-order"
    ensure_owner_directory(root, label="owned hub ordering test")
    receipt = sample_receipt(root / "state")
    hubs = (receipt.hubs[0], receipt.hubs[0]) if duplicate else receipt.hubs[::-1]
    target = root / "rejected.json"
    with pytest.raises(ReceiptIntegrityError, match="unique and sorted"):
        write_export_receipt(target, replace(receipt, hubs=hubs))
    assert not target.exists()
    accepted = write_export_receipt(root / "accepted.json", receipt)
    assert read_export_receipt(accepted) == receipt


@pytest.mark.parametrize(
    ("hubs", "message"),
    [([], "must be a tuple"), ((), "at least two hubs"), ((None, None), "HubExportEvidence")],
)
def test_public_writer_refuses_invalid_runtime_hub_containers(
    tmp_path: Path, hubs: tuple[HubExportEvidence, ...], message: str
) -> None:
    """Supply invalid runtime containers through pytest before publication."""
    root = tmp_path / "containers"
    ensure_owner_directory(root, label="owned receipt hub container test")
    receipt = sample_receipt(root / "state")
    target = root / "rejected.json"
    with pytest.raises(ReceiptIntegrityError, match=message):
        write_export_receipt(target, replace(receipt, hubs=hubs))
    assert not target.exists()
    accepted = write_export_receipt(root / "accepted.json", receipt)
    assert read_export_receipt(accepted) == receipt


@pytest.mark.parametrize("profile", ["diagnostic"])
def test_public_writer_requires_runtime_profile_enum(
    tmp_path: Path, profile: OtelAttributeProfile
) -> None:
    """Supply a raw string through pytest and require the semantic profile enum."""
    root = tmp_path / "profile"
    ensure_owner_directory(root, label="owned receipt profile test")
    receipt = sample_receipt(root / "state")
    target = root / "rejected.json"
    with pytest.raises(ReceiptIntegrityError, match="attribute profile"):
        write_export_receipt(target, replace(receipt, attribute_profile=profile))
    assert not target.exists()
    accepted = write_export_receipt(root / "accepted.json", receipt)
    assert read_export_receipt(accepted) == receipt


def test_public_receipt_round_trip_legacy_profile_and_empty_hub(tmp_path: Path) -> None:
    """Retain readable legacy evidence and valid zero-event hub rows."""
    root = tmp_path / "compatibility"
    ensure_owner_directory(root, label="owned receipt compatibility test")
    receipt = sample_receipt(root / "state")
    legacy = replace(receipt, schema_version=1, attribute_profile=OtelAttributeProfile.DIAGNOSTIC)
    assert "attribute_profile" not in legacy.to_dict()
    legacy_path = write_export_receipt(root / "legacy.json", legacy)
    assert read_export_receipt(legacy_path) == legacy
    empty = HubExportEvidence(
        hub_id="hub-c",
        cursor=0,
        event_count=0,
        first_seq=0,
        last_seq=0,
        merkle_root=build_root(()).root,
        clock_skew_seconds=0.0,
        status_written_at=9_999.0,
        last_success_at=9_998.0,
    )
    expanded = replace(receipt, hubs=(*receipt.hubs, empty))
    expanded_path = write_export_receipt(root / "empty-hub.json", expanded)
    assert read_export_receipt(expanded_path) == expanded


@pytest.mark.parametrize("hub_id", [None, 1, [], {}])
def test_public_writer_refuses_nonstrings_before_hub_sorting(tmp_path: Path, hub_id: str) -> None:
    """Supply invalid runtime identifiers through pytest and refuse before sorting."""
    root = tmp_path / "hub-id"
    ensure_owner_directory(root, label="owned hub identifier test")
    receipt = sample_receipt(root / "state")
    hub = replace(receipt.hubs[0], hub_id=hub_id)
    candidate = replace(receipt, hubs=(hub, receipt.hubs[1]))
    target = root / "rejected.json"
    with pytest.raises(ReceiptIntegrityError, match="hub id"):
        write_export_receipt(target, candidate)
    assert not target.exists()
    accepted = write_export_receipt(root / "accepted.json", receipt)
    assert read_export_receipt(accepted) == receipt


@pytest.mark.parametrize(
    ("case", "message"),
    [
        ("generation", "precedes the verified journal snapshot"),
        ("hubs", "hubs do not match"),
        ("graph", "graph event counts disagree"),
        ("spans", "empty federated"),
        ("traces", "empty federated"),
        ("privacy", "contains sensitive attributes"),
    ],
)
def test_public_builder_refuses_inconsistent_projection_and_recovers(
    tmp_path: Path, case: str, message: str
) -> None:
    """Bind builder refusals to real journal snapshots and public Core projections."""
    root = tmp_path / "builder"
    ensure_owner_directory(root, label="owned receipt builder test")
    snapshot = sample_snapshot(root / "state")
    batch = sample_batch(snapshot)
    projection = replace(
        batch.projection,
        spans=() if case == "spans" else batch.projection.spans,
        trace_count=0 if case == "traces" else batch.projection.trace_count,
    )
    if case == "privacy":
        first = replace(
            projection.spans[0],
            attributes=(*projection.spans[0].attributes, ("synapse.owner", "PRIVATE_OWNER")),
        )
        projection = replace(projection, spans=(first, *projection.spans[1:]))
    inconsistent = replace(
        batch,
        projection=projection,
        hubs=batch.hubs[::-1] if case == "hubs" else batch.hubs,
        event_count=batch.event_count + 1 if case == "graph" else batch.event_count,
    )
    with pytest.raises(ReceiptIntegrityError, match=message) as refused:
        build_export_receipt(
            snapshot,
            inconsistent,
            generated_at=NOW - 1 if case == "generation" else NOW,
            collector_base=COLLECTOR_BASE,
            collector_traces_endpoint=TRACE_ENDPOINT,
        )
    assert "PRIVATE_OWNER" not in str(refused.value)
    receipt = build_export_receipt(
        snapshot,
        batch,
        generated_at=NOW,
        collector_base=COLLECTOR_BASE,
        collector_traces_endpoint=TRACE_ENDPOINT,
    )
    target = write_export_receipt(root / "accepted.json", receipt)
    assert read_export_receipt(target) == receipt
