# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — federated OTel receipt semantic contracts
"""Exercise receipt construction, exact decoding, hashes, and invariants."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import cast

import pytest
from synapse_channel.core.causality_otel import OtelProjection

from otel_test_support import (
    COLLECTOR_BASE,
    HUB_A,
    HUB_B,
    NOW,
    SERVICE_NAME,
    TRACE_ENDPOINT,
    sample_batch,
    sample_receipt,
    sample_snapshot,
)
from synapse_fleet.otel_privacy import OtelAttributeProfile
from synapse_fleet.otel_receipt import (
    HubExportEvidence,
    OtelExportReceipt,
    ReceiptIntegrityError,
    build_export_receipt,
    decode_export_receipt,
    span_identity_sha256,
    validate_export_receipt,
)


def test_receipt_binds_projection_hubs_roots_clocks_and_honest_flags(tmp_path: Path) -> None:
    receipt = sample_receipt(tmp_path / "state")
    document = receipt.to_dict()

    assert receipt.local_id == "fleet-observer"
    assert receipt.schema_version == 3
    assert (receipt.correlation_contract, receipt.correlation_span_count) == ("", 0)
    assert (document["correlation_contract"], document["correlation_span_count"]) == ("", 0)
    assert document["correlation_uncorrelated_events"] == 0
    assert document["correlation_unreadable_events"] == 0
    assert receipt.service_name == SERVICE_NAME
    assert receipt.attribute_profile is OtelAttributeProfile.STRUCTURAL
    assert receipt.collector_base == COLLECTOR_BASE
    assert receipt.collector_traces_endpoint == TRACE_ENDPOINT
    assert receipt.span_count == 9
    assert receipt.trace_count == 2
    assert receipt.graph_event_count == 7
    assert receipt.federation_link_count == 1
    assert len(receipt.projection_sha256) == 64
    assert len(receipt.span_identity_sha256) == 64
    assert tuple(hub.hub_id for hub in receipt.hubs) == (HUB_A, HUB_B)
    assert all(len(hub.merkle_root) == 64 for hub in receipt.hubs)
    assert document["physical_host_separation_proven"] is False
    assert document["collector_visualisation_proven"] is False
    assert len(str(document["receipt_sha256"])) == 64
    assert decode_export_receipt(document) == receipt


def test_receipt_and_projection_digests_are_deterministic(tmp_path: Path) -> None:
    first = sample_receipt(tmp_path / "first")
    second = sample_receipt(tmp_path / "second")

    assert first.projection_sha256 == second.projection_sha256
    assert first.span_identity_sha256 == second.span_identity_sha256
    assert first.to_dict()["receipt_sha256"] == second.to_dict()["receipt_sha256"]


def test_span_identity_digest_ignores_collector_grouping_order() -> None:
    rows = (
        ("0" * 32, "1" * 16, "", "root", 1, 2),
        ("0" * 32, "2" * 16, "1" * 16, "event", 2, 2),
    )

    assert span_identity_sha256(rows) == span_identity_sha256(tuple(reversed(rows)))


def test_builder_refuses_snapshot_projection_disagreement_and_empty_batch(tmp_path: Path) -> None:
    snapshot = sample_snapshot(tmp_path / "state")
    batch = sample_batch(snapshot)

    with pytest.raises(ReceiptIntegrityError, match="hubs do not match"):
        build_export_receipt(
            snapshot,
            replace(batch, hubs=(HUB_A,)),
            generated_at=NOW,
            collector_base=COLLECTOR_BASE,
            collector_traces_endpoint=TRACE_ENDPOINT,
        )
    with pytest.raises(ReceiptIntegrityError, match="event counts disagree"):
        build_export_receipt(
            snapshot,
            replace(batch, event_count=999),
            generated_at=NOW,
            collector_base=COLLECTOR_BASE,
            collector_traces_endpoint=TRACE_ENDPOINT,
        )
    with pytest.raises(ReceiptIntegrityError, match="precedes the verified journal snapshot"):
        build_export_receipt(
            snapshot,
            batch,
            generated_at=NOW - 1,
            collector_base=COLLECTOR_BASE,
            collector_traces_endpoint=TRACE_ENDPOINT,
        )
    empty = replace(
        batch,
        projection=OtelProjection(spans=(), trace_count=0, skipped_events=0),
    )
    with pytest.raises(ReceiptIntegrityError, match="empty"):
        build_export_receipt(
            snapshot,
            empty,
            generated_at=NOW,
            collector_base=COLLECTOR_BASE,
            collector_traces_endpoint=TRACE_ENDPOINT,
        )
    exposed_span = replace(
        batch.projection.spans[0],
        attributes=(*batch.projection.spans[0].attributes, ("synapse.owner", "agent-a")),
    )
    exposed = replace(
        batch,
        projection=replace(
            batch.projection,
            spans=(exposed_span, *batch.projection.spans[1:]),
        ),
    )
    with pytest.raises(ReceiptIntegrityError, match="contains sensitive attributes"):
        build_export_receipt(
            snapshot,
            exposed,
            generated_at=NOW,
            collector_base=COLLECTOR_BASE,
            collector_traces_endpoint=TRACE_ENDPOINT,
        )


def test_decode_detects_body_tampering_and_exact_envelope(tmp_path: Path) -> None:
    receipt = sample_receipt(tmp_path / "state")

    tampered = receipt.to_dict()
    tampered["service_name"] = "changed-service"
    with pytest.raises(ReceiptIntegrityError, match="receipt SHA-256 does not match"):
        decode_export_receipt(tampered)

    extra = receipt.to_dict()
    extra["unexpected"] = True
    with pytest.raises(ReceiptIntegrityError, match="envelope fields"):
        decode_export_receipt(extra)

    missing = receipt.to_dict()
    del missing["trace_count"]
    with pytest.raises(ReceiptIntegrityError, match="envelope fields"):
        decode_export_receipt(missing)

    wrong_schema = receipt.to_dict()
    wrong_schema["schema_version"] = 99
    with pytest.raises(ReceiptIntegrityError, match="schema version"):
        decode_export_receipt(wrong_schema)

    invalid_profile = receipt.to_dict()
    invalid_profile["attribute_profile"] = "full"
    with pytest.raises(ReceiptIntegrityError, match="must be one of"):
        decode_export_receipt(invalid_profile)


def test_decoder_preserves_legacy_sensitive_receipt_semantics(tmp_path: Path) -> None:
    """Keep schema-one receipts verifiable as pre-schema-two diagnostic exports."""
    legacy = replace(
        sample_receipt(tmp_path / "legacy"),
        schema_version=1,
        attribute_profile=OtelAttributeProfile.DIAGNOSTIC,
    )
    document = legacy.to_dict()

    assert document["schema_version"] == 1
    assert "attribute_profile" not in document
    assert decode_export_receipt(document) == legacy


@pytest.mark.parametrize(
    ("field", "value", "match"),
    [
        ("generated_at", float("nan"), "finite number"),
        ("local_id", "", "non-blank string"),
        ("local_id", " ", "non-blank string"),
        ("generated_at", True, "finite number"),
        ("schema_version", True, "schema version"),
        ("attribute_profile", True, "must be one of"),
        ("span_count", True, "non-negative integer"),
        ("span_count", -1, "non-negative integer"),
        ("projection_sha256", "ABC", "64 lowercase"),
        ("span_identity_sha256", "ABC", "64 lowercase"),
        ("physical_host_separation_proven", True, "must remain false"),
        ("collector_visualisation_proven", True, "must remain false"),
    ],
)
def test_decode_refuses_invalid_field_types_and_claim_inflation(
    tmp_path: Path, field: str, value: object, match: str
) -> None:
    document = sample_receipt(tmp_path / field).to_dict()
    document[field] = value
    with pytest.raises(ReceiptIntegrityError, match=match):
        decode_export_receipt(document)


@pytest.mark.parametrize(
    ("base", "endpoint", "match"),
    [
        ("collector:4318", "collector:4318/v1/traces", "base URL is invalid"),
        ("http://u:p@collector", "http://u:p@collector/v1/traces", "base URL is invalid"),
        ("http://collector/", "http://collector/v1/traces", "not normalised"),
        ("http://collector/v1/traces", "http://collector/v1/traces", "not normalised"),
        ("http://collector:bad", "http://collector:bad/v1/traces", "URL is malformed"),
        ("http://[broken", "http://[broken/v1/traces", "URL is malformed"),
        ("http://collector\n.invalid", "http://collector.invalid/v1/traces", "base URL is invalid"),
        ("http://collector", "http://collector/wrong", "does not match"),
    ],
)
def test_semantic_validator_rechecks_collector_url_relation(
    tmp_path: Path, base: str, endpoint: str, match: str
) -> None:
    receipt = replace(
        sample_receipt(tmp_path / base.replace("/", "_")),
        collector_base=base,
        collector_traces_endpoint=endpoint,
    )
    with pytest.raises(ReceiptIntegrityError, match=match):
        validate_export_receipt(receipt)


def test_hub_rows_must_be_unique_sorted_and_sequence_consistent(tmp_path: Path) -> None:
    receipt = sample_receipt(tmp_path / "state")
    first, second = receipt.hubs

    with pytest.raises(ReceiptIntegrityError, match="unique and sorted"):
        validate_export_receipt(replace(receipt, hubs=(second, first)))
    with pytest.raises(ReceiptIntegrityError, match="unique and sorted"):
        validate_export_receipt(replace(receipt, hubs=(first, first)))
    invalid = replace(first, cursor=first.cursor + 1)
    with pytest.raises(ReceiptIntegrityError, match="sequence range"):
        validate_export_receipt(replace(receipt, hubs=(invalid, second)))
    empty_with_seq = HubExportEvidence(
        hub_id=HUB_A,
        cursor=1,
        event_count=0,
        first_seq=0,
        last_seq=0,
        merkle_root=first.merkle_root,
        clock_skew_seconds=0,
        status_written_at=NOW - 1,
        last_success_at=NOW - 2,
    )
    with pytest.raises(ReceiptIntegrityError, match="has sequences"):
        validate_export_receipt(replace(receipt, hubs=(empty_with_seq, second)))

    blank_id = replace(first, hub_id=" ")
    with pytest.raises(ReceiptIntegrityError, match="non-blank string"):
        validate_export_receipt(replace(receipt, hubs=(blank_id, second)))
    boolean_count = replace(first, event_count=cast("int", True))
    with pytest.raises(ReceiptIntegrityError, match="non-negative integer"):
        validate_export_receipt(replace(receipt, hubs=(boolean_count, second)))


def test_receipt_timestamps_must_follow_success_then_status(tmp_path: Path) -> None:
    receipt = sample_receipt(tmp_path / "state")
    first, second = receipt.hubs

    late_success = replace(first, last_success_at=first.status_written_at + 1)
    with pytest.raises(ReceiptIntegrityError, match="timestamps are inconsistent"):
        validate_export_receipt(replace(receipt, hubs=(late_success, second)))

    future_status = replace(first, status_written_at=receipt.generated_at + 1)
    with pytest.raises(ReceiptIntegrityError, match="timestamps are inconsistent"):
        validate_export_receipt(replace(receipt, hubs=(future_status, second)))


def test_decoder_refuses_non_list_hubs_and_inexact_hub_rows(tmp_path: Path) -> None:
    """Reject ambiguous hub containers before cross-field validation."""
    receipt = sample_receipt(tmp_path / "state")

    non_list = receipt.to_dict()
    non_list["hubs"] = {}
    with pytest.raises(ReceiptIntegrityError, match="hubs must be a list"):
        decode_export_receipt(non_list)

    non_object = receipt.to_dict()
    non_object["hubs"] = ["hub-a", receipt.hubs[1].to_dict()]
    with pytest.raises(ReceiptIntegrityError, match="hub row must be an object"):
        decode_export_receipt(non_object)

    extra_field = receipt.to_dict()
    assert isinstance(extra_field["hubs"], list)
    first = dict(extra_field["hubs"][0])
    first["unexpected"] = True
    extra_field["hubs"][0] = first
    with pytest.raises(ReceiptIntegrityError, match="hub row fields"):
        decode_export_receipt(extra_field)


@pytest.mark.parametrize(
    ("mutate", "match"),
    (
        (lambda receipt: replace(receipt, service_name=" "), "non-blank"),
        (lambda receipt: replace(receipt, schema_version=99), "schema version"),
        (
            lambda receipt: replace(
                receipt,
                attribute_profile=cast("OtelAttributeProfile", "full"),
            ),
            "attribute profile",
        ),
        (
            lambda receipt: replace(
                receipt,
                schema_version=1,
                attribute_profile=OtelAttributeProfile.STRUCTURAL,
            ),
            "legacy receipt schema implies",
        ),
        (lambda receipt: replace(receipt, collector_base=""), "non-blank"),
        (lambda receipt: replace(receipt, span_count=0), "counts must be positive"),
        (lambda receipt: replace(receipt, skipped_events=-1), "non-negative integer"),
        (
            lambda receipt: replace(receipt, federation_link_count=-1),
            "non-negative integer",
        ),
        (lambda receipt: replace(receipt, graph_event_count=1), "declared task traces"),
        (lambda receipt: replace(receipt, span_count=8), "event spans plus task roots"),
        (
            lambda receipt: replace(receipt, physical_host_separation_proven=True),
            "must remain false",
        ),
        (
            lambda receipt: replace(receipt, span_count=cast("int", True)),
            "non-negative integer",
        ),
        (
            lambda receipt: replace(receipt, skipped_events=cast("int", 1.5)),
            "non-negative integer",
        ),
        (
            lambda receipt: replace(
                receipt,
                physical_host_separation_proven=cast("bool", None),
            ),
            "must remain false",
        ),
        (
            lambda receipt: replace(
                receipt,
                hubs=cast("tuple[HubExportEvidence, ...]", list(receipt.hubs)),
            ),
            "must be a tuple",
        ),
        (
            lambda receipt: replace(
                receipt,
                hubs=cast("tuple[HubExportEvidence, ...]", (object(), object())),
            ),
            "must contain HubExportEvidence",
        ),
    ),
)
def test_semantic_validator_refuses_impossible_top_level_relations(
    tmp_path: Path,
    mutate: Callable[[OtelExportReceipt], OtelExportReceipt],
    match: str,
) -> None:
    """Reject direct dataclass inputs that could not arise from a projection."""
    receipt = mutate(sample_receipt(tmp_path / "state"))
    with pytest.raises(ReceiptIntegrityError, match=match):
        validate_export_receipt(receipt)


def test_hub_count_and_retained_event_total_bound_the_graph(tmp_path: Path) -> None:
    """Require federation and enough retained events for the declared graph."""
    receipt = sample_receipt(tmp_path / "state")
    first, second = receipt.hubs
    with pytest.raises(ReceiptIntegrityError, match="at least two hubs"):
        validate_export_receipt(replace(receipt, hubs=(first,)))

    too_small = (
        replace(first, cursor=1, event_count=1, first_seq=1, last_seq=1),
        replace(second, cursor=1, event_count=1, first_seq=1, last_seq=1),
    )
    with pytest.raises(ReceiptIntegrityError, match="retained hub event total"):
        validate_export_receipt(replace(receipt, hubs=too_small))

    empty = replace(first, cursor=0, event_count=0, first_seq=0, last_seq=0)
    large_second = replace(
        second,
        cursor=receipt.graph_event_count,
        event_count=receipt.graph_event_count,
        first_seq=1,
        last_seq=receipt.graph_event_count,
    )
    validate_export_receipt(replace(receipt, hubs=(empty, large_second)))


def test_pruned_window_receipt_round_trips_and_enforces_contiguous_bounds(tmp_path: Path) -> None:
    """Receipts with pruned_through_seq verify cleanly and reject tampered sequence horizons."""
    receipt = sample_receipt(tmp_path / "state")
    first, second = receipt.hubs
    assert "pruned_through_seq" not in first.to_dict()

    pruned_first = replace(
        first,
        pruned_through_seq=10,
        first_seq=11,
        last_seq=10 + first.event_count,
        cursor=10 + first.event_count,
    )
    pruned_empty_second = replace(
        second,
        pruned_through_seq=5,
        event_count=0,
        first_seq=0,
        last_seq=0,
        cursor=5,
    )
    large_pruned_first = replace(
        pruned_first,
        event_count=receipt.graph_event_count,
        last_seq=10 + receipt.graph_event_count,
        cursor=10 + receipt.graph_event_count,
    )
    pruned_receipt = replace(receipt, hubs=(large_pruned_first, pruned_empty_second))
    encoded = pruned_receipt.to_dict()
    assert decode_export_receipt(encoded) == pruned_receipt

    # Explicit zero pruned_through_seq in JSON is refused
    zero_horizon = dict(encoded)
    raw_hubs = cast("list[dict[str, object]]", encoded["hubs"])
    hubs_copy = [dict(h) for h in raw_hubs]
    hubs_copy[0]["pruned_through_seq"] = 0
    zero_horizon["hubs"] = hubs_copy
    with pytest.raises(ReceiptIntegrityError, match="must be positive"):
        decode_export_receipt(zero_horizon)

    # Legacy schema < 3 cannot carry pruned_through_seq
    with pytest.raises(ReceiptIntegrityError, match="before version 3"):
        validate_export_receipt(replace(pruned_receipt, schema_version=2))

    # Empty pruned hub whose cursor != pruned_through_seq fails closed
    bad_empty = replace(pruned_empty_second, cursor=6)
    with pytest.raises(ReceiptIntegrityError, match="has sequences"):
        validate_export_receipt(replace(pruned_receipt, hubs=(large_pruned_first, bad_empty)))

    # Non-empty pruned hub with gap between pruned_through_seq and first_seq fails closed
    bad_start = replace(large_pruned_first, first_seq=12)
    with pytest.raises(ReceiptIntegrityError, match="sequence range is invalid"):
        validate_export_receipt(replace(pruned_receipt, hubs=(bad_start, pruned_empty_second)))
