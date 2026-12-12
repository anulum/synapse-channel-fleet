# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — exact raw OTLP to Core projection reconstruction tests
"""Prove that offline capture decoding is exact and fail-closed."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import cast

import pytest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.trace.v1.trace_pb2 import Span, Status
from synapse_channel.core.causality_otel import OtelProjection
from synapse_channel.otel_export import push_projection

from otel_test_support import capturing_collector, sample_batch, sample_snapshot
from runtime_type_support import raises_for_invalid_argument
from synapse_fleet.otel_capture import OtelCaptureError, decode_captured_projection
from synapse_fleet.otel_receipt import projection_sha256


@dataclass(frozen=True)
class CaptureFixture:
    """Raw protobuf bytes and the exact projection sent to the collector."""

    payload: bytes
    projection: OtelProjection


@pytest.fixture(scope="module")
def capture(tmp_path_factory: pytest.TempPathFactory) -> CaptureFixture:
    """Send one real Core projection through the official OTLP exporter."""
    snapshot = sample_snapshot(tmp_path_factory.mktemp("otel-capture") / "state")
    batch = sample_batch(snapshot)
    with capturing_collector() as collector:
        exported = push_projection(
            batch.projection,
            f"{collector.base_url}/v1/traces",
        )
    assert exported == len(batch.projection.spans)
    return CaptureFixture(
        payload=collector.requests["/v1/traces"][1],
        projection=batch.projection,
    )


def _request(capture: CaptureFixture) -> ExportTraceServiceRequest:
    """Return an independently mutable request for one corruption case."""
    request = ExportTraceServiceRequest()
    request.ParseFromString(capture.payload)
    return request


def _spans(request: ExportTraceServiceRequest) -> list[Span]:
    """Flatten every span in wire order."""
    return [
        span
        for resource in request.resource_spans
        for scope in resource.scope_spans
        for span in scope.spans
    ]


def _linked_span(request: ExportTraceServiceRequest) -> Span:
    """Return the sample span carrying the cross-hub dependency link."""
    return next(span for span in _spans(request) if span.links)


def test_capture_reconstructs_the_exact_core_projection(capture: CaptureFixture) -> None:
    """Round-trip every public projection field through official OTLP bytes."""
    decoded = decode_captured_projection(
        _request(capture),
        expected_service_name=capture.projection.service_name,
        skipped_events=capture.projection.skipped_events,
    )

    assert decoded.projection == capture.projection
    assert projection_sha256(decoded.projection) == projection_sha256(capture.projection)
    assert decoded.hub_ids == ("hub-a", "hub-b")
    assert decoded.federation_link_count == 1
    assert len(decoded.identities) == len(capture.projection.spans)


@pytest.mark.parametrize("service_name", ("", " padded "))
def test_capture_refuses_invalid_expected_service_name(
    capture: CaptureFixture,
    service_name: str,
) -> None:
    """Reject an ambiguous verifier expectation before parsing the capture."""
    with pytest.raises(OtelCaptureError, match="expectation is invalid"):
        decode_captured_projection(
            _request(capture),
            expected_service_name=service_name,
            skipped_events=0,
        )


@pytest.mark.parametrize("failure", ("resources", "spans"))
def test_capture_refuses_empty_otlp_envelopes(
    capture: CaptureFixture,
    failure: str,
) -> None:
    """Require both a resource envelope and at least one exported span."""
    request = _request(capture)
    if failure == "resources":
        request.ClearField("resource_spans")
    else:
        for resource in request.resource_spans:
            for scope in resource.scope_spans:
                scope.ClearField("spans")
    with pytest.raises(OtelCaptureError, match="no resource spans|no spans"):
        decode_captured_projection(
            request,
            expected_service_name=capture.projection.service_name,
            skipped_events=0,
        )


@pytest.mark.parametrize("failure", ("missing", "wrong", "duplicate", "non-string"))
def test_capture_requires_one_exact_string_service_name(
    capture: CaptureFixture,
    failure: str,
) -> None:
    """Refuse missing, conflicting, ambiguous, or lossy resource identity."""
    request = _request(capture)
    attributes = request.resource_spans[0].resource.attributes
    service = next(attribute for attribute in attributes if attribute.key == "service.name")
    if failure == "missing":
        attributes.remove(service)
    elif failure == "wrong":
        service.value.string_value = "other-service"
    elif failure == "duplicate":
        attributes.add().CopyFrom(service)
    else:
        service.value.Clear()
        service.value.int_value = 1

    with pytest.raises(OtelCaptureError):
        decode_captured_projection(
            request,
            expected_service_name=capture.projection.service_name,
            skipped_events=0,
        )


def _zero_trace_id(request: ExportTraceServiceRequest) -> None:
    _spans(request)[0].trace_id = bytes(16)


def _duplicate_identity(request: ExportTraceServiceRequest) -> None:
    first, second = _spans(request)[:2]
    second.trace_id = first.trace_id
    second.span_id = first.span_id


def _wrong_kind(request: ExportTraceServiceRequest) -> None:
    _spans(request)[0].kind = Span.SPAN_KIND_SERVER


def _invalid_parent_id(request: ExportTraceServiceRequest) -> None:
    child = next(span for span in _spans(request) if span.parent_span_id)
    child.parent_span_id = bytes(8)


def _empty_name(request: ExportTraceServiceRequest) -> None:
    _spans(request)[0].name = ""


def _backwards_time(request: ExportTraceServiceRequest) -> None:
    span = _spans(request)[0]
    span.end_time_unix_nano = span.start_time_unix_nano - 1


def _unexpected_event(request: ExportTraceServiceRequest) -> None:
    _spans(request)[0].events.add().name = "unexpected"


def _dropped_attribute(request: ExportTraceServiceRequest) -> None:
    _spans(request)[0].dropped_attributes_count = 1


def _boolean_attribute(request: ExportTraceServiceRequest) -> None:
    attribute = _spans(request)[0].attributes[0]
    attribute.value.Clear()
    attribute.value.bool_value = True


def _duplicate_attribute(request: ExportTraceServiceRequest) -> None:
    span = _spans(request)[0]
    span.attributes.add().CopyFrom(span.attributes[0])


def _invalid_link_id(request: ExportTraceServiceRequest) -> None:
    _linked_span(request).links[0].span_id = bytes(8)


def _inexact_link_attributes(request: ExportTraceServiceRequest) -> None:
    link = _linked_span(request).links[0]
    detail = next(attribute for attribute in link.attributes if attribute.key == "synapse.detail")
    link.attributes.remove(detail)


def _dropped_link_attribute(request: ExportTraceServiceRequest) -> None:
    _linked_span(request).links[0].dropped_attributes_count = 1


def _empty_attribute_key(request: ExportTraceServiceRequest) -> None:
    _spans(request)[0].attributes[0].key = ""


def _ok_status(request: ExportTraceServiceRequest) -> None:
    _spans(request)[0].status.code = Status.STATUS_CODE_OK


def _status_message(request: ExportTraceServiceRequest) -> None:
    _spans(request)[0].status.message = "unexpected"


@pytest.mark.parametrize(
    ("mutate", "match"),
    (
        (_zero_trace_id, "invalid trace or span id"),
        (_duplicate_identity, "repeats a trace/span identity"),
        (_wrong_kind, "span kind"),
        (_invalid_parent_id, "invalid parent span id"),
        (_empty_name, "name must not be empty"),
        (_backwards_time, "ends before"),
        (_unexpected_event, "events absent"),
        (_dropped_attribute, "dropped projection data"),
        (_boolean_attribute, "is not text or a number"),
        (_duplicate_attribute, "repeats attribute"),
        (_invalid_link_id, "invalid id"),
        (_inexact_link_attributes, "invalid attributes"),
        (_dropped_link_attribute, "dropped attributes"),
        (_empty_attribute_key, "empty attribute key"),
        (_ok_status, "unsupported status"),
        (_status_message, "unexpected status message"),
    ),
)
def test_capture_refuses_lossy_or_non_core_span_shapes(
    capture: CaptureFixture,
    mutate: Callable[[ExportTraceServiceRequest], None],
    match: str,
) -> None:
    """Reject fields that cannot round-trip to the public Core contract."""
    request = _request(capture)
    mutate(request)

    with pytest.raises(OtelCaptureError, match=match):
        decode_captured_projection(
            request,
            expected_service_name=capture.projection.service_name,
            skipped_events=0,
        )


@pytest.mark.parametrize("skipped", (True, -1, 1.5))
def test_capture_refuses_invalid_receipt_only_skipped_counts(
    capture: CaptureFixture,
    skipped: object,
) -> None:
    """Do not admit ambiguous counts that OTLP itself cannot carry."""
    with raises_for_invalid_argument(
        OtelCaptureError, match="non-negative integer", untyped=not isinstance(skipped, int)
    ):
        decode_captured_projection(
            _request(capture),
            expected_service_name=capture.projection.service_name,
            skipped_events=cast("int", skipped),
        )


def test_resource_attributes_must_be_text(capture: CaptureFixture) -> None:
    """A resource carries only text; a number there is refused."""
    request = _request(capture)
    attribute = request.resource_spans[0].resource.attributes.add()
    attribute.key = "host.cpu"
    attribute.value.int_value = 4
    with pytest.raises(OtelCaptureError, match="resource attribute 'host.cpu' is not a string"):
        decode_captured_projection(
            request,
            expected_service_name=capture.projection.service_name,
            skipped_events=capture.projection.skipped_events,
        )
