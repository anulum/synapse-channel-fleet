# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict OTLP capture to Core projection reconstruction
"""Reconstruct Core's exact SDK-independent projection from raw OTLP bytes.

The production exporter is intentionally one-way, but an offline cross-hub verifier
must prove more than ids and counts. This adapter decodes every projection
field preserved by OTLP—span attributes, links, status, names, timing, and
contexts—back into Core's public record contract. Resource-only SDK metadata
is ignored; the exact ``service.name`` remains mandatory. A correlated export
carries the correlation contract name and its schema URL on the resource and
integer or float values on correlation spans; the record counts the wire does
not carry are supplied from the export receipt.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.common.v1.common_pb2 import KeyValue
from opentelemetry.proto.trace.v1.trace_pb2 import Span, Status
from synapse_channel.federation_api.evidence import (
    CONTRACT_RESOURCE_ATTRIBUTE,
    SPAN_STATUS_ERROR,
    SPAN_STATUS_UNSET,
    OtelProjection,
    OtelSpanRecord,
    SpanAttributeValue,
    SpanLinkRecord,
)


class OtelCaptureError(ValueError):
    """Raw OTLP capture cannot represent the shipped Core projection exactly."""


@dataclass(frozen=True)
class CapturedOtelProjection:
    """One reconstructed projection and its independently checked indexes."""

    projection: OtelProjection
    identities: frozenset[tuple[bytes, bytes]]
    hub_ids: tuple[str, ...]
    federation_link_count: int


def decode_captured_projection(
    request: ExportTraceServiceRequest,
    *,
    expected_service_name: str,
    skipped_events: int,
    uncorrelated_events: int = 0,
    unreadable_events: int = 0,
) -> CapturedOtelProjection:
    """Decode an OTLP request into Core records or refuse lossy evidence.

    Parameters
    ----------
    request : ExportTraceServiceRequest
        Official collector-side OTLP protobuf request.
    expected_service_name : str
        Exact service committed by the export receipt.
    skipped_events : int
        Receipt count not carried by the OTLP wire model.
    uncorrelated_events : int, default=0
        Receipt events that matched no span, a count the OTLP wire model does
        not carry; only a correlated capture may have it non-zero.
    unreadable_events : int, default=0
        Receipt events that could not be read, a count the OTLP wire model does
        not carry; only a correlated capture may have it non-zero.

    Returns
    -------
    CapturedOtelProjection
        Reconstructed public projection plus global identity and federation
        indexes used by the cross-hub verifier.

    Raises
    ------
    OtelCaptureError
        If the request is ambiguous, lossy, or outside Core's exporter shape.
    """
    if not expected_service_name or expected_service_name != expected_service_name.strip():
        raise OtelCaptureError("collector service.name expectation is invalid")
    if isinstance(skipped_events, bool) or not isinstance(skipped_events, int):
        raise OtelCaptureError("collector skipped-event count must be a non-negative integer")
    if skipped_events < 0:
        raise OtelCaptureError("collector skipped-event count must be a non-negative integer")
    for count in (uncorrelated_events, unreadable_events):
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise OtelCaptureError("collector correlation counts must be non-negative integers")
    if not request.resource_spans:
        raise OtelCaptureError("collector request contains no resource spans")

    records: list[OtelSpanRecord] = []
    identities: set[tuple[bytes, bytes]] = set()
    trace_ids: set[bytes] = set()
    hub_ids: set[str] = set()
    federation_links = 0
    correlations: set[tuple[str, str]] = set()
    for resource in request.resource_spans:
        resource_attributes = _string_attributes(resource.resource.attributes, "resource")
        service_name = resource_attributes.get("service.name")
        if service_name is None:
            raise OtelCaptureError("collector resource omits service.name")
        if service_name != expected_service_name:
            raise OtelCaptureError("collector service.name does not match export receipt")
        correlations.add(
            (resource_attributes.get(CONTRACT_RESOURCE_ATTRIBUTE, ""), str(resource.schema_url))
        )
        for scope in resource.scope_spans:
            for span in scope.spans:
                record, identity, span_hub, link_count = _decode_span(span)
                if identity in identities:
                    raise OtelCaptureError("collector capture repeats a trace/span identity")
                identities.add(identity)
                trace_ids.add(identity[0])
                if span_hub is not None:
                    hub_ids.add(span_hub)
                federation_links += link_count
                records.append(record)
    if not records:
        raise OtelCaptureError("collector request contains no spans")
    if len(correlations) != 1:
        raise OtelCaptureError("collector resources disagree on the correlation contract")
    contract, schema_url = correlations.pop()
    if bool(contract) != bool(schema_url):
        raise OtelCaptureError("collector correlation contract and schema URL must come together")
    if not contract and (uncorrelated_events or unreadable_events):
        raise OtelCaptureError("an uncorrelated capture cannot carry correlation counts")

    projection = OtelProjection(
        spans=tuple(records),
        trace_count=len(trace_ids),
        skipped_events=skipped_events,
        service_name=expected_service_name,
        filtered_out_tasks=0,
        schema_url=schema_url,
        uncorrelated_events=uncorrelated_events,
        filtered_out_events=0,
        correlation_contract=contract,
        unreadable_events=unreadable_events,
    )
    return CapturedOtelProjection(
        projection=projection,
        identities=frozenset(identities),
        hub_ids=tuple(sorted(hub_ids)),
        federation_link_count=federation_links,
    )


def _decode_span(
    span: Span,
) -> tuple[OtelSpanRecord, tuple[bytes, bytes], str | None, int]:
    """Decode one span while rejecting SDK loss counters and invalid fields."""
    trace_id = bytes(span.trace_id)
    span_id = bytes(span.span_id)
    parent_id = bytes(span.parent_span_id)
    if len(trace_id) != 16 or len(span_id) != 8 or not any(trace_id) or not any(span_id):
        raise OtelCaptureError("collector span carries an invalid trace or span id")
    if parent_id and (len(parent_id) != 8 or not any(parent_id)):
        raise OtelCaptureError("collector span carries an invalid parent span id")
    if span.kind != Span.SPAN_KIND_INTERNAL:
        raise OtelCaptureError("collector span kind is not Core's internal span kind")
    if not span.name:
        raise OtelCaptureError("collector span name must not be empty")
    if span.end_time_unix_nano < span.start_time_unix_nano:
        raise OtelCaptureError("collector span ends before it starts")
    if span.events or span.dropped_events_count:
        raise OtelCaptureError("collector span carries events absent from Core's projection")
    if span.dropped_attributes_count or span.dropped_links_count:
        raise OtelCaptureError("collector span reports dropped projection data")

    attributes = _span_attributes(span.attributes, f"span {span.name!r}")
    links = tuple(_decode_link(link, span.name) for link in span.links)
    federation_links = sum(link.relation.startswith("federation:") for link in links)
    status = _decode_status(span.status, span.name)
    return (
        OtelSpanRecord(
            trace_id_hex=trace_id.hex(),
            span_id_hex=span_id.hex(),
            parent_span_id_hex=parent_id.hex(),
            name=span.name,
            start_ns=int(span.start_time_unix_nano),
            end_ns=int(span.end_time_unix_nano),
            attributes=tuple(sorted(attributes.items(), key=lambda pair: pair[0])),
            links=links,
            status=status,
        ),
        (trace_id, span_id),
        _hub_id(attributes.get("synapse.hub_id")),
        federation_links,
    )


def _hub_id(value: SpanAttributeValue | None) -> str | None:
    """Return a span's hub id, refusing one that is not text."""
    if value is None or isinstance(value, str):
        return value
    raise OtelCaptureError("collector span hub id is not a string")


def _span_attributes(entries: Iterable[KeyValue], label: str) -> dict[str, SpanAttributeValue]:
    """Return unique span attributes of the three kinds Core emits.

    Coordination spans carry text; correlation spans also carry integers and
    floats. Booleans, bytes, arrays and maps are not part of Core's projection.
    """
    result: dict[str, SpanAttributeValue] = {}
    for entry in entries:
        key = str(entry.key)
        if not key:
            raise OtelCaptureError(f"{label} carries an empty attribute key")
        if key in result:
            raise OtelCaptureError(f"{label} repeats attribute {key!r}")
        kind = entry.value.WhichOneof("value")
        if kind == "string_value":
            result[key] = str(entry.value.string_value)
        elif kind == "int_value":
            result[key] = int(entry.value.int_value)
        elif kind == "double_value":
            result[key] = float(entry.value.double_value)
        else:
            raise OtelCaptureError(f"{label} attribute {key!r} is not text or a number")
    return result


def _decode_link(link: Span.Link, span_name: str) -> SpanLinkRecord:
    """Decode one exact Core link record."""
    trace_id = bytes(link.trace_id)
    span_id = bytes(link.span_id)
    if len(trace_id) != 16 or len(span_id) != 8 or not any(trace_id) or not any(span_id):
        raise OtelCaptureError(f"collector link on span {span_name!r} carries an invalid id")
    if link.dropped_attributes_count:
        raise OtelCaptureError(f"collector link on span {span_name!r} reports dropped attributes")
    attributes = _string_attributes(link.attributes, f"link on {span_name!r}")
    if set(attributes) != {"synapse.relation", "synapse.detail"}:
        raise OtelCaptureError(f"collector link on span {span_name!r} has invalid attributes")
    return SpanLinkRecord(
        trace_id_hex=trace_id.hex(),
        span_id_hex=span_id.hex(),
        relation=attributes["synapse.relation"],
        detail=attributes["synapse.detail"],
    )


def _decode_status(status: Status, span_name: str) -> str:
    """Map only Core's two statuses and refuse a lossy description."""
    if status.message:
        raise OtelCaptureError(f"collector span {span_name!r} carries an unexpected status message")
    if status.code == Status.STATUS_CODE_UNSET:
        return SPAN_STATUS_UNSET
    if status.code == Status.STATUS_CODE_ERROR:
        return SPAN_STATUS_ERROR
    raise OtelCaptureError(f"collector span {span_name!r} carries an unsupported status")


def _string_attributes(entries: Iterable[KeyValue], label: str) -> dict[str, str]:
    """Return unique text attributes, refusing every other OTLP value kind."""
    result: dict[str, str] = {}
    for key, value in _span_attributes(entries, label).items():
        if not isinstance(value, str):
            raise OtelCaptureError(f"{label} attribute {key!r} is not a string")
        result[key] = value
    return result
