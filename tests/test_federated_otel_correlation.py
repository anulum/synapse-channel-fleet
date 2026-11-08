# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — correlation contract v1 across federated hubs
"""Model calls and operations from two hubs join one task trace under contract v1."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.common.v1.common_pb2 import KeyValue
from synapse_channel.core.causality_otel import OtelProjection, span_id_for_root
from synapse_channel.core.correlation_contract import (
    CORRELATION_CONTRACT,
    CORRELATION_SCHEMA_URL,
    FAMILY_MODEL_CALL,
    FAMILY_OPERATION,
    FAMILY_OUTCOME,
    FAMILY_POLICY_DECISION,
    FAMILY_VERIFICATION,
    contract_mismatches,
)
from synapse_channel.otel_export import push_projection

from otel_correlation_test_support import OBSERVATION, TARGET, correlated_logs
from otel_test_support import (
    HUB_A,
    HUB_B,
    NOW,
    capturing_collector,
    federated_logs,
    write_federated_state,
)
from synapse_fleet.federated_otel import build_federated_otel_projection, span_id_for_hub_event
from synapse_fleet.fleet_cli_parser import build_parser
from synapse_fleet.otel_capture import OtelCaptureError, decode_captured_projection
from synapse_fleet.otel_cli import run_otel_command
from synapse_fleet.otel_privacy import OtelAttributeProfile, validate_projection_privacy
from synapse_fleet.otel_receipt import (
    ReceiptIntegrityError,
    decode_export_receipt,
    projection_sha256,
    validate_export_receipt,
)
from synapse_fleet.otel_receipt_io import read_export_receipt

_FAMILIES = (
    ("model usage ", FAMILY_MODEL_CALL),
    ("claim denied ", FAMILY_POLICY_DECISION),
    ("operation outcome ", FAMILY_OUTCOME),
    ("operation verified ", FAMILY_VERIFICATION),
    ("operation ", FAMILY_OPERATION),
)


def _family(name: str) -> str | None:
    return next((family for prefix, family in _FAMILIES if name.startswith(prefix)), None)


def test_two_hubs_join_one_task_trace_under_contract_v1() -> None:
    """Usage from hub A and the operation chain from hub B conform and keep hub identity."""
    batch = build_federated_otel_projection(correlated_logs(), correlate=True)
    projection = batch.projection
    assert (projection.schema_url, projection.correlation_contract) == (
        CORRELATION_SCHEMA_URL,
        CORRELATION_CONTRACT,
    )
    assert (projection.uncorrelated_events, projection.unreadable_events) == (1, 1)
    correlated = [span for span in projection.spans if _family(span.name)]
    assert [span.name for span in correlated] == [
        "model usage m-1",
        "operation op-1",
        "operation outcome confirmed_done",
        "operation verified observed verified",
    ]
    for span in correlated:
        family = _family(span.name)
        assert family is not None
        assert contract_mismatches(family, dict(span.attributes)) == ()
        assert TARGET not in str(span.attributes) and OBSERVATION not in str(span.attributes)
    usage, declaration, outcome, verification = correlated
    assert usage.span_id_hex == span_id_for_hub_event(HUB_A, 5)
    assert usage.parent_span_id_hex == span_id_for_root("producer")
    assert declaration.span_id_hex == span_id_for_hub_event(HUB_B, 4)
    assert declaration.end_ns == verification.start_ns
    for child in (outcome, verification):
        assert child.parent_span_id_hex == declaration.span_id_hex
    assert len({span.span_id_hex for span in projection.spans}) == len(projection.spans)


def test_correlation_spans_follow_the_task_and_do_not_depend_on_mapping_order() -> None:
    """Each task's correlation spans follow its coordination spans, hub by hub."""
    logs = correlated_logs()
    forward = build_federated_otel_projection(logs, correlate=True).projection
    backward = build_federated_otel_projection(dict(reversed(list(logs.items()))), correlate=True)
    assert projection_sha256(forward) == projection_sha256(backward.projection)
    producer = [
        span for span in forward.spans if span.trace_id_hex == forward.spans[0].trace_id_hex
    ]
    families = [_family(span.name) for span in producer]
    first = families.index(FAMILY_MODEL_CALL)
    assert all(family is None for family in families[:first])
    assert all(family is not None for family in families[first:])


def test_profiles_change_coordination_spans_only() -> None:
    """Structural and diagnostic exports carry the same contract v1 spans."""
    logs = correlated_logs()
    structural = build_federated_otel_projection(logs, correlate=True).projection
    diagnostic = build_federated_otel_projection(
        logs, correlate=True, attribute_profile=OtelAttributeProfile.DIAGNOSTIC
    ).projection
    validate_projection_privacy(structural, OtelAttributeProfile.STRUCTURAL)
    assert [s for s in structural.spans if _family(s.name)] == [
        s for s in diagnostic.spans if _family(s.name)
    ]


def test_without_correlate_the_projection_is_unchanged() -> None:
    """The flag is off by default and adds nothing when off."""
    logs = correlated_logs()
    plain = build_federated_otel_projection(logs).projection
    assert plain == build_federated_otel_projection(federated_logs()).projection
    assert (plain.schema_url, plain.correlation_contract, plain.unreadable_events) == ("", "", 0)


def _export(state: Path, receipt: Path, *extra: str) -> list[str]:
    return [
        "otel",
        "export",
        "--state-dir",
        str(state),
        "--endpoint",
        "http://collector.test:4318",
        "--receipt",
        str(receipt),
        *extra,
    ]


def test_cli_export_correlates_and_binds_the_contract_in_the_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``--correlate`` pushes the correlated projection; the receipt digest binds it."""
    state = tmp_path / "state"
    write_federated_state(state, logs=correlated_logs())
    pushed: list[OtelProjection] = []

    def push(projection: OtelProjection, endpoint: str, *, timeout: float) -> int:
        pushed.append(projection)
        return len(projection.spans)

    receipt_path = tmp_path / "receipt.json"
    args = build_parser().parse_args(_export(state, receipt_path, "--correlate"))
    assert run_otel_command(args, clock=lambda: NOW, pusher=push) == 0
    output = capsys.readouterr().out
    assert f"correlation={CORRELATION_CONTRACT} unmatched=1 unreadable=1" in output
    receipt = read_export_receipt(receipt_path)
    assert receipt.projection_sha256 == projection_sha256(pushed[0])
    assert receipt.span_count == len(pushed[0].spans)
    plain_path = tmp_path / "plain.json"
    assert (
        run_otel_command(
            build_parser().parse_args(_export(state, plain_path)), clock=lambda: NOW, pusher=push
        )
        == 0
    )
    assert "correlation=" not in capsys.readouterr().out
    assert pushed[1].correlation_contract == ""


def _receipt_document(tmp_path: Path) -> dict[str, object]:
    state = tmp_path / "state"
    write_federated_state(state, logs=correlated_logs())
    receipt_path = tmp_path / "receipt.json"
    args = build_parser().parse_args(_export(state, receipt_path, "--correlate"))
    assert (
        run_otel_command(args, clock=lambda: NOW, pusher=lambda p, e, *, timeout: len(p.spans)) == 0
    )
    receipt = read_export_receipt(receipt_path)
    assert (receipt.schema_version, receipt.correlation_span_count) == (3, 4)
    assert receipt.correlation_contract == CORRELATION_CONTRACT
    return receipt.to_dict()


def test_a_v3_receipt_decodes_and_earlier_schemas_cannot_name_a_contract(tmp_path: Path) -> None:
    """The contract and its span count are bound, checked and refused where they cannot be."""
    document = _receipt_document(tmp_path)
    receipt = decode_export_receipt(document)
    assert decode_export_receipt(receipt.to_dict()) == receipt
    refusals = {
        "unsupported contract": replace(receipt, correlation_contract="synapse.correlation.v9"),
        "spans without a contract": replace(receipt, correlation_contract=""),
        "contract before v3": replace(receipt, schema_version=2),
        "span total": replace(receipt, correlation_span_count=3),
    }
    messages = {
        "unsupported contract": "contract is not supported",
        "spans without a contract": "correlation records without a contract",
        "contract before v3": "before version 3 cannot name a contract",
        "span total": "event spans plus task roots and correlation spans",
    }
    for case, candidate in refusals.items():
        with pytest.raises(ReceiptIntegrityError, match=messages[case]):
            validate_export_receipt(candidate)
    missing = {key: value for key, value in document.items() if key != "correlation_span_count"}
    with pytest.raises(ReceiptIntegrityError, match="envelope fields"):
        decode_export_receipt(missing)
    with pytest.raises(ReceiptIntegrityError, match="contract is not supported"):
        decode_export_receipt({**document, "correlation_contract": ["synapse.correlation.v1"]})


def test_offline_verify_reports_the_contract(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``otel verify`` names the contract and its span count of a correlated receipt."""
    _receipt_document(tmp_path)
    capsys.readouterr()
    verify = ["otel", "verify", "--receipt", str(tmp_path / "receipt.json")]
    assert run_otel_command(build_parser().parse_args(verify)) == 0
    output = capsys.readouterr().out
    assert f"correlation={CORRELATION_CONTRACT} correlation_spans=4 physical=false" in output


def _captured(projection: OtelProjection) -> ExportTraceServiceRequest:
    """Send one projection through Core's OTLP exporter and parse the raw request."""
    with capturing_collector() as collector:
        assert push_projection(projection, f"{collector.base_url}/v1/traces") == len(
            projection.spans
        )
    request = ExportTraceServiceRequest()
    request.ParseFromString(collector.requests["/v1/traces"][1])
    return request


def test_offline_capture_reconstructs_the_correlated_projection() -> None:
    """Integer and float values, the contract and its schema survive the OTLP wire."""
    projection = build_federated_otel_projection(correlated_logs(), correlate=True).projection
    request = _captured(projection)
    decoded = decode_captured_projection(
        request,
        expected_service_name=projection.service_name,
        skipped_events=projection.skipped_events,
        uncorrelated_events=projection.uncorrelated_events,
        unreadable_events=projection.unreadable_events,
    )
    assert projection_sha256(decoded.projection) == projection_sha256(projection)
    assert decoded.hub_ids == (HUB_A, HUB_B)
    with pytest.raises(OtelCaptureError, match="non-negative integers"):
        decode_captured_projection(
            request,
            expected_service_name=projection.service_name,
            skipped_events=0,
            unreadable_events=-1,
        )
    plain = _captured(build_federated_otel_projection(correlated_logs()).projection)
    with pytest.raises(OtelCaptureError, match="cannot carry correlation counts"):
        decode_captured_projection(
            plain,
            expected_service_name=projection.service_name,
            skipped_events=0,
            unreadable_events=1,
        )


def test_offline_capture_refuses_a_split_or_half_stated_contract() -> None:
    """Resources must agree, and the contract and schema URL come together."""
    projection = build_federated_otel_projection(correlated_logs(), correlate=True).projection
    request = _captured(projection)
    half = ExportTraceServiceRequest()
    half.CopyFrom(request)
    half.resource_spans[0].schema_url = ""
    with pytest.raises(OtelCaptureError, match="must come together"):
        decode_captured_projection(
            half, expected_service_name=projection.service_name, skipped_events=0
        )
    split = ExportTraceServiceRequest()
    split.CopyFrom(request)
    extra = split.resource_spans.add()
    extra.resource.CopyFrom(request.resource_spans[0].resource)
    with pytest.raises(OtelCaptureError, match="disagree on the correlation contract"):
        decode_captured_projection(
            split, expected_service_name=projection.service_name, skipped_events=0
        )
    hub = ExportTraceServiceRequest()
    hub.CopyFrom(request)
    attribute = next(a for a in _first_spans(hub) if a.key == "synapse.hub_id")
    attribute.value.Clear()
    attribute.value.int_value = 7
    with pytest.raises(OtelCaptureError, match="hub id is not a string"):
        decode_captured_projection(
            hub, expected_service_name=projection.service_name, skipped_events=0
        )


def _first_spans(request: ExportTraceServiceRequest) -> list[KeyValue]:
    """Return the attributes of the first span that names its hub."""
    for resource in request.resource_spans:
        for scope in resource.scope_spans:
            for span in scope.spans:
                if any(entry.key == "synapse.hub_id" for entry in span.attributes):
                    return list(span.attributes)
    raise AssertionError("no span names its hub")
