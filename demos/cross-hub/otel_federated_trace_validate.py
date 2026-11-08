# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — offline cross-hub federated OTLP capture verifier
"""Bind a production export receipt to raw collector-side OTLP protobuf.

The verdict proves that the captured protobuf carries the exact exported span
identities, service, hub set, trace count, and cross-hub links. It deliberately
does not infer physical host separation or a Grafana/Jaeger visualisation from
those bytes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import stat
import sys
from collections.abc import Sequence
from pathlib import Path

from google.protobuf.message import (  # type: ignore[import-untyped] # protobuf has no inline stubs
    DecodeError,
)
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.trace.v1.trace_pb2 import Span

from synapse_fleet.otel_capture import OtelCaptureError, decode_captured_projection
from synapse_fleet.otel_privacy import (
    OtelAttributeProfile,
    validate_projection_privacy,
)
from synapse_fleet.otel_receipt import (
    ReceiptIntegrityError,
    projection_sha256,
    span_identity_sha256,
)
from synapse_fleet.otel_receipt_io import read_export_receipt

VERDICT_SCHEMA_VERSION = 1
MAX_CAPTURE_BYTES = 64 * 1024 * 1024


class CrossHubOtelEvidenceError(ValueError):
    """Cross-hub collector evidence is unsafe, malformed, or inconsistent."""


def build_parser() -> argparse.ArgumentParser:
    """Build the offline verifier argument parser."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", required=True, help="production mode-0600 export receipt")
    parser.add_argument("--collector-capture", required=True, help="raw OTLP request protobuf")
    parser.add_argument("--host-label", required=True, help="operator-recorded capture host")
    parser.add_argument(
        "--clock-skew",
        action="append",
        required=True,
        metavar="HUB=SECONDS",
        help="offline clock measurement for each receipt hub",
    )
    parser.add_argument("--skew-warn-seconds", type=float, default=5.0)
    parser.add_argument("--out", required=True, help="new mode-0600 offline verdict")
    return parser


def verify_capture(args: argparse.Namespace) -> dict[str, object]:
    """Verify the receipt, captured protobuf, clocks, and cross-bindings."""
    receipt_path = Path(args.receipt)
    receipt = read_export_receipt(receipt_path)
    capture_path = Path(args.collector_capture)
    capture = _owner_file(capture_path, MAX_CAPTURE_BYTES, "collector capture")
    try:
        request = ExportTraceServiceRequest.FromString(capture)
    except DecodeError as exc:
        raise CrossHubOtelEvidenceError(
            f"collector capture is not OTLP trace protobuf: {exc}"
        ) from None
    spans = [
        span
        for resource in request.resource_spans
        for scope in resource.scope_spans
        for span in scope.spans
    ]
    if len(spans) != receipt.span_count:
        raise CrossHubOtelEvidenceError("collector span count does not match export receipt")

    try:
        captured = decode_captured_projection(
            request,
            expected_service_name=receipt.service_name,
            skipped_events=receipt.skipped_events,
            uncorrelated_events=receipt.correlation_uncorrelated_events,
            unreadable_events=receipt.correlation_unreadable_events,
        )
    except OtelCaptureError as exc:
        raise CrossHubOtelEvidenceError(str(exc)) from None
    if captured.projection.correlation_contract != receipt.correlation_contract:
        raise CrossHubOtelEvidenceError("collector correlation contract does not match receipt")

    expected_hubs = tuple(hub.hub_id for hub in receipt.hubs)
    if captured.hub_ids != expected_hubs:
        raise CrossHubOtelEvidenceError("collector span hub ids do not match export receipt")
    if captured.projection.trace_count != receipt.trace_count:
        raise CrossHubOtelEvidenceError("collector trace count does not match export receipt")
    if (
        captured.federation_link_count != receipt.federation_link_count
        or captured.federation_link_count == 0
    ):
        raise CrossHubOtelEvidenceError("collector federation-link count does not match receipt")
    rows = tuple(
        (
            span.trace_id_hex,
            span.span_id_hex,
            span.parent_span_id_hex,
            span.name,
            span.start_ns,
            span.end_ns,
        )
        for span in captured.projection.spans
    )
    if span_identity_sha256(rows) != receipt.span_identity_sha256:
        raise CrossHubOtelEvidenceError("collector span-identity SHA-256 does not match receipt")
    _verify_references(spans, set(captured.identities))
    try:
        validate_projection_privacy(captured.projection, receipt.attribute_profile)
    except ValueError as exc:
        raise CrossHubOtelEvidenceError(str(exc)) from None
    if projection_sha256(captured.projection) != receipt.projection_sha256:
        raise CrossHubOtelEvidenceError("collector projection SHA-256 does not match receipt")

    skew_limit = _finite_nonnegative(args.skew_warn_seconds, "skew warning threshold")
    offline_skews = _clock_skews(args.clock_skew, expected_hubs)
    clock_warnings = [
        f"{hub_id} offline clock skew {seconds:+.6f}s exceeds {skew_limit:.6f}s"
        for hub_id, seconds in offline_skews.items()
        if abs(seconds) > skew_limit
    ]
    host_label = str(args.host_label).strip()
    if not host_label or len(host_label) > 256:
        raise CrossHubOtelEvidenceError("host label must contain 1..256 non-blank characters")

    body: dict[str, object] = {
        "schema_version": VERDICT_SCHEMA_VERSION,
        "verdict": "collector-protocol-replay-passed",
        "host_label": host_label,
        "service_name": receipt.service_name,
        "attribute_profile": receipt.attribute_profile.value,
        "sensitive_attributes_allowed": (
            receipt.attribute_profile is OtelAttributeProfile.DIAGNOSTIC
        ),
        "collector_base": receipt.collector_base,
        "hubs": [
            {
                "hub_id": hub.hub_id,
                "cursor": hub.cursor,
                "event_count": hub.event_count,
                "merkle_root": hub.merkle_root,
                "export_clock_skew_seconds": hub.clock_skew_seconds,
                "offline_clock_skew_seconds": offline_skews[hub.hub_id],
            }
            for hub in receipt.hubs
        ],
        "span_count": receipt.span_count,
        "trace_count": receipt.trace_count,
        "federation_link_count": receipt.federation_link_count,
        "projection_sha256": receipt.projection_sha256,
        "span_identity_sha256": receipt.span_identity_sha256,
        "export_receipt_sha256": receipt.to_dict()["receipt_sha256"],
        "collector_capture_sha256": hashlib.sha256(capture).hexdigest(),
        "collector_capture_bytes": len(capture),
        "clock_warnings": clock_warnings,
        "collector_protocol_capture_bound": True,
        "federated_trace_proven": True,
        "physical_host_separation_proven": False,
        "collector_visualisation_proven": False,
        "limitations": [
            "physical host separation requires independent custody and host records",
            "Grafana or Jaeger visualisation requires a separately captured backend view",
        ],
    }
    return {**body, "verdict_sha256": _digest(body)}


def _verify_references(spans: Sequence[Span], identities: set[tuple[bytes, bytes]]) -> None:
    """Require every parent and link context to resolve inside the full batch."""
    for span in spans:
        trace_id = bytes(span.trace_id)
        if span.parent_span_id and (trace_id, bytes(span.parent_span_id)) not in identities:
            raise CrossHubOtelEvidenceError(
                f"collector parent for span {span.name!r} is unresolved"
            )
        for link in span.links:
            linked = (bytes(link.trace_id), bytes(link.span_id))
            if linked not in identities:
                raise CrossHubOtelEvidenceError(
                    f"collector link on span {span.name!r} is unresolved"
                )


def _clock_skews(specs: list[str], expected_hubs: tuple[str, ...]) -> dict[str, float]:
    """Parse exactly one finite offline measurement for every receipt hub."""
    result: dict[str, float] = {}
    for spec in specs:
        hub_id, separator, raw_seconds = spec.partition("=")
        if not separator or hub_id not in expected_hubs or hub_id in result:
            raise CrossHubOtelEvidenceError("clock skew must name each receipt hub exactly once")
        try:
            seconds = float(raw_seconds)
        except ValueError:
            raise CrossHubOtelEvidenceError("clock skew seconds must be finite numbers") from None
        if not math.isfinite(seconds):
            raise CrossHubOtelEvidenceError("clock skew seconds must be finite numbers")
        result[hub_id] = seconds
    if tuple(sorted(result)) != expected_hubs:
        raise CrossHubOtelEvidenceError("clock skew must name each receipt hub exactly once")
    return result


def _owner_file(path: Path, maximum: int, label: str) -> bytes:
    """Read one bounded, mode-0600, regular non-symlink evidence file."""
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise CrossHubOtelEvidenceError(f"{label} is unavailable: {exc}") from None
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise CrossHubOtelEvidenceError(f"{label} must be a regular non-symlink file")
        if stat.S_IMODE(before.st_mode) != 0o600:
            raise CrossHubOtelEvidenceError(f"{label} mode must be 0600")
        if before.st_size <= 0 or before.st_size > maximum:
            raise CrossHubOtelEvidenceError(f"{label} size is outside the safety bound")
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = -1
            capture = handle.read(maximum + 1)
            after = os.fstat(handle.fileno())
        if len(capture) != before.st_size or _file_identity(before) != _file_identity(after):
            raise CrossHubOtelEvidenceError(f"{label} changed while it was read")
        return capture
    except OSError as exc:
        raise CrossHubOtelEvidenceError(f"{label} is unreadable: {exc}") from None
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _file_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int]:
    """Return fields that expose replacement or same-size mutation."""
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _write_new(path: Path, document: dict[str, object]) -> None:
    """Write one new mode-0600 verdict with file and directory fsync."""
    parent = path.parent
    if parent.is_symlink() or not parent.is_dir():
        raise CrossHubOtelEvidenceError("verdict directory must be a real existing directory")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as exc:
        raise CrossHubOtelEvidenceError(
            f"verdict target is unavailable for new-only create: {exc}"
        ) from None
    created = True
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        directory = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        created = False
    finally:
        if created:
            path.unlink(missing_ok=True)


def _finite_nonnegative(value: object, label: str) -> float:
    """Return one finite non-negative number."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise CrossHubOtelEvidenceError(f"{label} must be a finite non-negative number")
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise CrossHubOtelEvidenceError(f"{label} must be a finite non-negative number")
    return number


def _digest(document: dict[str, object]) -> str:
    """Return SHA-256 over canonical JSON."""
    payload = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def main() -> int:
    """Run the offline verifier and publish one new verdict."""
    args = build_parser().parse_args()
    try:
        verdict = verify_capture(args)
        _write_new(Path(args.out), verdict)
    except (CrossHubOtelEvidenceError, ReceiptIntegrityError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(
        f"collector protocol replay passed: spans={verdict['span_count']} "
        f"links={verdict['federation_link_count']} physical=false visualisation=false"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
