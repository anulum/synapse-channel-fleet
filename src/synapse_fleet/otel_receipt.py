# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict evidence receipt for federated OTLP exports
"""Bind one successful collector push to its verified Fleet input and spans.

The receipt is an integrity and custody artifact, not a remote attestation. It
commits the exact SDK-independent projection, per-hub RFC 6962 roots, cursors,
clock evidence, collector endpoint, and exported counts; from schema version 3
it also names the correlation contract of a correlated export and counts its
correlation spans. It is created new-only
with POSIX mode ``0600`` or a protected owner DACL on Windows after Core reports
OTLP success, and verifies its own canonical SHA-256 when read offline.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import cast
from urllib.parse import urlsplit

from synapse_channel.federation_api.evidence import (
    CORRELATION_CONTRACT,
    OtelProjection,
    projection_to_json,
)

from synapse_fleet.federated_otel import FederatedOtelBatch
from synapse_fleet.otel_journal import FederatedJournalSnapshot
from synapse_fleet.otel_privacy import (
    OtelAttributeProfile,
    parse_otel_attribute_profile,
    validate_projection_privacy,
)

RECEIPT_SCHEMA_VERSION = 3
"""Current federated OTel export-receipt schema."""

_LEGACY_RECEIPT_SCHEMA_VERSION = 1
_PROFILE_RECEIPT_SCHEMA_VERSION = 2
_SUPPORTED_RECEIPT_SCHEMAS = frozenset(
    {_LEGACY_RECEIPT_SCHEMA_VERSION, _PROFILE_RECEIPT_SCHEMA_VERSION, RECEIPT_SCHEMA_VERSION}
)
_CORRELATION_FIELDS = frozenset(
    {
        "correlation_contract",
        "correlation_span_count",
        "correlation_uncorrelated_events",
        "correlation_unreadable_events",
    }
)

_HEX = frozenset("0123456789abcdef")


@dataclass(frozen=True)
class HubExportEvidence:
    """Receipt evidence for one verified peer mirror."""

    hub_id: str
    cursor: int
    event_count: int
    first_seq: int
    last_seq: int
    merkle_root: str
    clock_skew_seconds: float
    status_written_at: float
    last_success_at: float
    pruned_through_seq: int = 0

    def to_dict(self) -> dict[str, object]:
        """Return the stable JSON representation."""
        document: dict[str, object] = {
            "hub_id": self.hub_id,
            "cursor": self.cursor,
            "event_count": self.event_count,
            "first_seq": self.first_seq,
            "last_seq": self.last_seq,
            "merkle_root": self.merkle_root,
            "clock_skew_seconds": self.clock_skew_seconds,
            "status_written_at": self.status_written_at,
            "last_success_at": self.last_success_at,
        }
        if self.pruned_through_seq > 0:
            document["pruned_through_seq"] = self.pruned_through_seq
        return document


@dataclass(frozen=True)
class OtelExportReceipt:
    """A self-verifying record of one accepted OTLP trace push."""

    schema_version: int
    generated_at: float
    local_id: str
    service_name: str
    attribute_profile: OtelAttributeProfile
    collector_base: str
    collector_traces_endpoint: str
    span_count: int
    trace_count: int
    skipped_events: int
    graph_event_count: int
    federation_link_count: int
    projection_sha256: str
    span_identity_sha256: str
    hubs: tuple[HubExportEvidence, ...]
    physical_host_separation_proven: bool = False
    collector_visualisation_proven: bool = False
    correlation_contract: str = ""
    correlation_span_count: int = 0
    correlation_uncorrelated_events: int = 0
    correlation_unreadable_events: int = 0

    def body(self) -> dict[str, object]:
        """Return every hashed receipt field except the self-digest."""
        body: dict[str, object] = {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "local_id": self.local_id,
            "service_name": self.service_name,
            "collector_base": self.collector_base,
            "collector_traces_endpoint": self.collector_traces_endpoint,
            "span_count": self.span_count,
            "trace_count": self.trace_count,
            "skipped_events": self.skipped_events,
            "graph_event_count": self.graph_event_count,
            "federation_link_count": self.federation_link_count,
            "projection_sha256": self.projection_sha256,
            "span_identity_sha256": self.span_identity_sha256,
            "hubs": [hub.to_dict() for hub in self.hubs],
            "physical_host_separation_proven": self.physical_host_separation_proven,
            "collector_visualisation_proven": self.collector_visualisation_proven,
        }
        if self.schema_version >= _PROFILE_RECEIPT_SCHEMA_VERSION:
            body["attribute_profile"] = self.attribute_profile.value
        if self.schema_version >= RECEIPT_SCHEMA_VERSION:
            body["correlation_contract"] = self.correlation_contract
            body["correlation_span_count"] = self.correlation_span_count
            body["correlation_uncorrelated_events"] = self.correlation_uncorrelated_events
            body["correlation_unreadable_events"] = self.correlation_unreadable_events
        return body

    def to_dict(self) -> dict[str, object]:
        """Return the complete self-verifying JSON envelope."""
        body = self.body()
        return {**body, "receipt_sha256": _digest(body)}


class ReceiptIntegrityError(ValueError):
    """An OTel export receipt is malformed, ambiguous, or inconsistent."""


def build_export_receipt(
    snapshot: FederatedJournalSnapshot,
    batch: FederatedOtelBatch,
    *,
    generated_at: float,
    collector_base: str,
    collector_traces_endpoint: str,
) -> OtelExportReceipt:
    """Build a receipt after the collector accepted ``batch``.

    Parameters
    ----------
    snapshot : FederatedJournalSnapshot
        Complete journal and status evidence used by the projection.
    batch : FederatedOtelBatch
        Exact SDK-independent projection passed to Core's exporter.
    generated_at : float
        Finite UNIX timestamp sampled after exporter success.
    collector_base : str
        Sanitized operator-supplied collector base URL.
    collector_traces_endpoint : str
        Full traces endpoint derived from ``collector_base``.

    Returns
    -------
    OtelExportReceipt
        Canonical export evidence ready for new-only publication.

    Raises
    ------
    ReceiptIntegrityError
        If snapshot and projection hub or count evidence disagree.
    """
    receipt_time = _finite(generated_at, "receipt generated_at")
    if receipt_time < snapshot.captured_at:
        raise ReceiptIntegrityError("receipt generated_at precedes the verified journal snapshot")
    if tuple(hub.hub_id for hub in snapshot.hubs) != batch.hubs:
        raise ReceiptIntegrityError("journal snapshot hubs do not match the OTel projection")
    if snapshot.graph_event_count != batch.event_count:
        raise ReceiptIntegrityError("journal and OTel graph event counts disagree")
    if not batch.projection.spans or not batch.projection.trace_count:
        raise ReceiptIntegrityError("refusing an empty federated OTel export receipt")
    try:
        validate_projection_privacy(batch.projection, batch.attribute_profile)
    except ValueError as exc:
        raise ReceiptIntegrityError(str(exc)) from None
    hubs = tuple(
        HubExportEvidence(
            hub_id=hub.hub_id,
            cursor=hub.cursor,
            event_count=hub.event_count,
            first_seq=hub.first_seq,
            last_seq=hub.last_seq,
            merkle_root=hub.merkle_root,
            clock_skew_seconds=hub.clock_skew_seconds,
            status_written_at=hub.status_written_at,
            last_success_at=hub.last_success_at,
            pruned_through_seq=hub.pruned_through_seq,
        )
        for hub in snapshot.hubs
    )
    receipt = OtelExportReceipt(
        schema_version=RECEIPT_SCHEMA_VERSION,
        generated_at=receipt_time,
        local_id=snapshot.local_id,
        service_name=batch.projection.service_name,
        attribute_profile=batch.attribute_profile,
        collector_base=collector_base,
        collector_traces_endpoint=collector_traces_endpoint,
        span_count=len(batch.projection.spans),
        trace_count=batch.projection.trace_count,
        skipped_events=batch.projection.skipped_events,
        graph_event_count=batch.event_count,
        federation_link_count=batch.federation_link_count,
        projection_sha256=projection_sha256(batch.projection),
        span_identity_sha256=span_identity_sha256(
            tuple(
                (
                    span.trace_id_hex,
                    span.span_id_hex,
                    span.parent_span_id_hex,
                    span.name,
                    span.start_ns,
                    span.end_ns,
                )
                for span in batch.projection.spans
            )
        ),
        hubs=hubs,
        correlation_contract=batch.projection.correlation_contract,
        correlation_span_count=batch.correlation_span_count,
        correlation_uncorrelated_events=batch.projection.uncorrelated_events,
        correlation_unreadable_events=batch.projection.unreadable_events,
    )
    validate_export_receipt(receipt)
    return receipt


def decode_export_receipt(document: Mapping[str, object]) -> OtelExportReceipt:
    """Decode a supported exact mapping and verify its self-digest.

    Parameters
    ----------
    document : collections.abc.Mapping[str, object]
        Strict-JSON mapping loaded by the filesystem adapter.

    Returns
    -------
    OtelExportReceipt
        Fully validated receipt.

    Raises
    ------
    ReceiptIntegrityError
        If fields, schema, cross-field invariants, or self-digest fail.
    """
    common_fields = {
        "schema_version",
        "generated_at",
        "local_id",
        "service_name",
        "collector_base",
        "collector_traces_endpoint",
        "span_count",
        "trace_count",
        "skipped_events",
        "graph_event_count",
        "federation_link_count",
        "projection_sha256",
        "span_identity_sha256",
        "hubs",
        "physical_host_separation_proven",
        "collector_visualisation_proven",
        "receipt_sha256",
    }
    schema_version = document.get("schema_version")
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version not in _SUPPORTED_RECEIPT_SCHEMAS
    ):
        raise ReceiptIntegrityError("receipt envelope fields or schema version are invalid")
    expected = (
        common_fields
        if schema_version == _LEGACY_RECEIPT_SCHEMA_VERSION
        else common_fields | {"attribute_profile"}
    )
    if schema_version >= RECEIPT_SCHEMA_VERSION:
        expected |= _CORRELATION_FIELDS
    if set(document) != expected:
        raise ReceiptIntegrityError("receipt envelope fields or schema version are invalid")
    try:
        attribute_profile = (
            OtelAttributeProfile.DIAGNOSTIC
            if schema_version == _LEGACY_RECEIPT_SCHEMA_VERSION
            else parse_otel_attribute_profile(document["attribute_profile"])
        )
    except ValueError as exc:
        raise ReceiptIntegrityError(str(exc)) from None
    raw_hubs = document["hubs"]
    if not isinstance(raw_hubs, list):
        raise ReceiptIntegrityError("receipt hubs must be a list")
    hubs = tuple(_hub_from_mapping(item) for item in raw_hubs)
    receipt = OtelExportReceipt(
        schema_version=schema_version,
        generated_at=_finite(document["generated_at"], "receipt generated_at"),
        local_id=_text(document["local_id"], "receipt local_id"),
        service_name=_text(document["service_name"], "receipt service_name"),
        attribute_profile=attribute_profile,
        collector_base=_text(document["collector_base"], "receipt collector_base"),
        collector_traces_endpoint=_text(
            document["collector_traces_endpoint"], "receipt traces endpoint"
        ),
        span_count=_integer(document["span_count"], "receipt span_count"),
        trace_count=_integer(document["trace_count"], "receipt trace_count"),
        skipped_events=_integer(document["skipped_events"], "receipt skipped_events"),
        graph_event_count=_integer(document["graph_event_count"], "receipt graph event count"),
        federation_link_count=_integer(
            document["federation_link_count"], "receipt federation link count"
        ),
        projection_sha256=_digest_text(document["projection_sha256"], "projection SHA-256"),
        span_identity_sha256=_digest_text(
            document["span_identity_sha256"], "span identity SHA-256"
        ),
        hubs=hubs,
        physical_host_separation_proven=_false_flag(
            document["physical_host_separation_proven"], "physical-host flag"
        ),
        collector_visualisation_proven=_false_flag(
            document["collector_visualisation_proven"], "collector-visualisation flag"
        ),
        correlation_contract=_contract(document.get("correlation_contract", "")),
        correlation_span_count=_integer(
            document.get("correlation_span_count", 0), "receipt correlation span count"
        ),
        correlation_uncorrelated_events=_integer(
            document.get("correlation_uncorrelated_events", 0),
            "receipt correlation uncorrelated events",
        ),
        correlation_unreadable_events=_integer(
            document.get("correlation_unreadable_events", 0),
            "receipt correlation unreadable events",
        ),
    )
    validate_export_receipt(receipt)
    supplied_digest = _digest_text(document["receipt_sha256"], "receipt SHA-256")
    if supplied_digest != _digest(receipt.body()):
        raise ReceiptIntegrityError("receipt SHA-256 does not match its canonical body")
    return receipt


def _hub_from_mapping(value: object) -> HubExportEvidence:
    """Decode one exact per-hub receipt row."""
    if not isinstance(value, Mapping):
        raise ReceiptIntegrityError("receipt hub row must be an object")
    row = cast("Mapping[str, object]", value)
    expected = {
        "hub_id",
        "cursor",
        "event_count",
        "first_seq",
        "last_seq",
        "merkle_root",
        "clock_skew_seconds",
        "status_written_at",
        "last_success_at",
    }
    keys = set(row)
    if keys != expected and keys != expected | {"pruned_through_seq"}:
        raise ReceiptIntegrityError("receipt hub row fields are invalid")
    pruned_through_seq = 0
    if "pruned_through_seq" in row:
        pruned_through_seq = _integer(row["pruned_through_seq"], "receipt hub pruned_through_seq")
        if pruned_through_seq <= 0:
            raise ReceiptIntegrityError("receipt hub pruned_through_seq must be positive")
    return HubExportEvidence(
        hub_id=_text(row["hub_id"], "receipt hub id"),
        cursor=_integer(row["cursor"], "receipt hub cursor"),
        event_count=_integer(row["event_count"], "receipt hub event count"),
        first_seq=_integer(row["first_seq"], "receipt hub first sequence"),
        last_seq=_integer(row["last_seq"], "receipt hub last sequence"),
        merkle_root=_digest_text(row["merkle_root"], "receipt hub Merkle root"),
        clock_skew_seconds=_finite(row["clock_skew_seconds"], "receipt hub clock skew"),
        status_written_at=_finite(row["status_written_at"], "receipt hub status timestamp"),
        last_success_at=_finite(row["last_success_at"], "receipt hub success timestamp"),
        pruned_through_seq=pruned_through_seq,
    )


def validate_export_receipt(receipt: OtelExportReceipt) -> None:
    """Enforce every cross-field receipt invariant.

    Parameters
    ----------
    receipt : OtelExportReceipt
        Candidate semantic receipt.

    Raises
    ------
    ReceiptIntegrityError
        If any field or relation is invalid.
    """
    if (
        isinstance(receipt.schema_version, bool)
        or not isinstance(receipt.schema_version, int)
        or receipt.schema_version not in _SUPPORTED_RECEIPT_SCHEMAS
    ):
        raise ReceiptIntegrityError("receipt schema version is invalid")
    if not isinstance(receipt.attribute_profile, OtelAttributeProfile):
        raise ReceiptIntegrityError("receipt attribute profile is invalid")
    if (
        receipt.schema_version == _LEGACY_RECEIPT_SCHEMA_VERSION
        and receipt.attribute_profile is not OtelAttributeProfile.DIAGNOSTIC
    ):
        raise ReceiptIntegrityError(
            "legacy receipt schema implies the diagnostic attribute profile"
        )
    _finite(receipt.generated_at, "receipt generated_at")
    _text(receipt.local_id, "receipt local_id")
    _text(receipt.service_name, "receipt service name")
    _text(receipt.collector_base, "receipt collector base")
    _text(receipt.collector_traces_endpoint, "receipt traces endpoint")
    _validate_collector_urls(receipt.collector_base, receipt.collector_traces_endpoint)
    _integer(receipt.span_count, "receipt span_count")
    _integer(receipt.trace_count, "receipt trace_count")
    _integer(receipt.skipped_events, "receipt skipped_events")
    _integer(receipt.graph_event_count, "receipt graph event count")
    _integer(receipt.federation_link_count, "receipt federation link count")
    if receipt.span_count <= 0 or receipt.trace_count <= 0 or receipt.graph_event_count <= 0:
        raise ReceiptIntegrityError("receipt span, trace, and graph counts must be positive")
    represented_events = receipt.graph_event_count - receipt.skipped_events
    if represented_events < receipt.trace_count:
        raise ReceiptIntegrityError("receipt graph cannot contain the declared task traces")
    _contract(receipt.correlation_contract)
    correlation_counts = (
        _integer(receipt.correlation_span_count, "receipt correlation span count"),
        _integer(
            receipt.correlation_uncorrelated_events, "receipt correlation uncorrelated events"
        ),
        _integer(receipt.correlation_unreadable_events, "receipt correlation unreadable events"),
    )
    if not receipt.correlation_contract and any(correlation_counts):
        raise ReceiptIntegrityError("receipt counts correlation records without a contract")
    if receipt.schema_version < RECEIPT_SCHEMA_VERSION and receipt.correlation_contract:
        raise ReceiptIntegrityError("receipt schema before version 3 cannot name a contract")
    expected_spans = represented_events + receipt.trace_count + receipt.correlation_span_count
    if receipt.span_count != expected_spans:
        raise ReceiptIntegrityError(
            "receipt span count does not match event spans plus task roots and correlation spans"
        )
    _digest_text(receipt.projection_sha256, "projection SHA-256")
    _digest_text(receipt.span_identity_sha256, "span identity SHA-256")
    _false_flag(receipt.physical_host_separation_proven, "physical-host flag")
    _false_flag(receipt.collector_visualisation_proven, "collector-visualisation flag")
    if not isinstance(receipt.hubs, tuple):
        raise ReceiptIntegrityError("receipt hubs must be a tuple")
    if len(receipt.hubs) < 2:
        raise ReceiptIntegrityError("receipt requires at least two hubs")
    if any(not isinstance(hub, HubExportEvidence) for hub in receipt.hubs):
        raise ReceiptIntegrityError("receipt hubs must contain HubExportEvidence rows")
    hub_ids = [_text(hub.hub_id, "receipt hub id") for hub in receipt.hubs]
    if hub_ids != sorted(hub_ids) or len(hub_ids) != len(set(hub_ids)):
        raise ReceiptIntegrityError("receipt hub ids must be unique and sorted")
    for hub in receipt.hubs:
        _integer(hub.cursor, f"cursor for {hub.hub_id!r}")
        _integer(hub.event_count, f"event count for {hub.hub_id!r}")
        _integer(hub.first_seq, f"first sequence for {hub.hub_id!r}")
        _integer(hub.last_seq, f"last sequence for {hub.hub_id!r}")
        _integer(hub.pruned_through_seq, f"pruned sequence for {hub.hub_id!r}")
        if hub.pruned_through_seq > 0 and receipt.schema_version < RECEIPT_SCHEMA_VERSION:
            raise ReceiptIntegrityError(
                "receipt schema before version 3 cannot carry pruned_through_seq"
            )
        _digest_text(hub.merkle_root, f"Merkle root for {hub.hub_id!r}")
        _finite(hub.clock_skew_seconds, f"clock skew for {hub.hub_id!r}")
        _finite(hub.status_written_at, f"status timestamp for {hub.hub_id!r}")
        _finite(hub.last_success_at, f"success timestamp for {hub.hub_id!r}")
        if (
            hub.last_success_at > hub.status_written_at
            or hub.status_written_at > receipt.generated_at
        ):
            raise ReceiptIntegrityError(f"receipt timestamps are inconsistent for {hub.hub_id!r}")
        if hub.event_count == 0:
            if hub.first_seq or hub.last_seq or hub.cursor != hub.pruned_through_seq:
                raise ReceiptIntegrityError(f"empty receipt hub {hub.hub_id!r} has sequences")
        elif (
            hub.first_seq != hub.pruned_through_seq + 1
            or hub.last_seq != hub.pruned_through_seq + hub.event_count
            or hub.cursor != hub.last_seq
        ):
            raise ReceiptIntegrityError(f"receipt sequence range is invalid for {hub.hub_id!r}")
    if sum(hub.event_count for hub in receipt.hubs) < receipt.graph_event_count:
        raise ReceiptIntegrityError("receipt graph count exceeds the retained hub event total")


def _contract(value: object) -> str:
    """Return an empty contract name or exactly the correlation contract Fleet supports."""
    if value not in ("", CORRELATION_CONTRACT) or not isinstance(value, str):
        raise ReceiptIntegrityError("receipt correlation contract is not supported")
    return value


def _digest(value: Mapping[str, object]) -> str:
    """Return the SHA-256 of a canonical JSON object."""
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _text(value: object, label: str) -> str:
    """Return one non-empty string."""
    if not isinstance(value, str) or not value.strip():
        raise ReceiptIntegrityError(f"{label} must be a non-blank string")
    return value


def _integer(value: object, label: str) -> int:
    """Return one non-negative non-boolean integer."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ReceiptIntegrityError(f"{label} must be a non-negative integer")
    return value


def _finite(value: object, label: str) -> float:
    """Return one finite non-boolean number."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ReceiptIntegrityError(f"{label} must be a finite number")
    try:
        number = float(value)
    except OverflowError:
        raise ReceiptIntegrityError(f"{label} must be a finite number") from None
    if not math.isfinite(number):
        raise ReceiptIntegrityError(f"{label} must be a finite number")
    return number


def _false_flag(value: object, label: str) -> bool:
    """Accept only the honest literal ``false`` for a local-proof flag."""
    if value is not False:
        raise ReceiptIntegrityError(f"{label} must remain false in schema version one")
    return False


def _digest_text(value: object, label: str) -> str:
    """Return a validated lowercase SHA-256 string."""
    text = _text(value, label)
    _require_digest(text, label)
    return text


def _require_digest(value: str, label: str) -> None:
    """Require exactly 64 lowercase hexadecimal characters."""
    if len(value) != 64 or any(character not in _HEX for character in value):
        raise ReceiptIntegrityError(f"{label} must be 64 lowercase hexadecimal characters")


def _validate_collector_urls(base: str, traces_endpoint: str) -> None:
    """Require a sanitized base and its exact OTLP traces child URL."""
    try:
        parsed = urlsplit(base)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError:
        raise ReceiptIntegrityError("receipt collector URL is malformed") from None
    if (
        base != base.strip()
        or any(character in base for character in ("\r", "\n", "\x00"))
        or parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or hostname is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ReceiptIntegrityError("receipt collector base URL is invalid")
    normalised = base.rstrip("/")
    if base != normalised or normalised.endswith(("/v1/traces", "/v1/metrics")):
        raise ReceiptIntegrityError("receipt collector base URL is not normalised")
    if traces_endpoint != f"{normalised}/v1/traces":
        raise ReceiptIntegrityError("receipt traces endpoint does not match collector base")


def span_identity_sha256(
    rows: Sequence[tuple[str, str, str, str, int, int]],
) -> str:
    """Commit stable OTel span identities and timing fields.

    Parameters
    ----------
    rows : collections.abc.Sequence[tuple[str, str, str, str, int, int]]
        ``(trace_id, span_id, parent_span_id, name, start_ns, end_ns)`` rows.
        Ordering is ignored so collector regrouping does not change the digest.

    Returns
    -------
    str
        Lowercase SHA-256 over the sorted canonical rows.
    """
    canonical = {
        "spans": [
            {
                "trace_id": trace_id,
                "span_id": span_id,
                "parent_span_id": parent_span_id,
                "name": name,
                "start_ns": start_ns,
                "end_ns": end_ns,
            }
            for trace_id, span_id, parent_span_id, name, start_ns, end_ns in sorted(rows)
        ]
    }
    return _digest(canonical)


def projection_sha256(projection: OtelProjection) -> str:
    """Commit every field in Core's SDK-independent OTel projection."""
    return _digest(projection_to_json(projection))
