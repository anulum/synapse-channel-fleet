# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub federated OTel offline-validator regressions
"""Corrupt real exported OTLP evidence across each verifier boundary."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.trace.v1.trace_pb2 import Span, Status

from cross_hub_otel_validator_test_support import (
    ValidEvidence,
    copy_evidence,
    run_validator,
)
from cross_hub_otel_validator_test_support import (
    valid_evidence as valid_evidence_fixture,  # noqa: F401 - pytest fixture discovery
)
from otel_test_support import (
    HUB_A,
    HUB_B,
)
from synapse_fleet.otel_receipt import span_identity_sha256
from synapse_fleet.otel_receipt_io import read_export_receipt, write_export_receipt


@pytest.fixture(name="valid_evidence")
def _valid_evidence_alias(request: pytest.FixtureRequest) -> ValidEvidence:
    """Expose the shared module-scoped fixture under its semantic name."""
    evidence = request.getfixturevalue("valid_evidence_fixture")
    if not isinstance(evidence, ValidEvidence):
        raise TypeError("shared valid-evidence fixture returned an invalid value")
    return evidence


def _request(path: Path) -> ExportTraceServiceRequest:
    """Decode a mutable official protobuf request."""
    request = ExportTraceServiceRequest()
    request.ParseFromString(path.read_bytes())
    return request


def _spans(request: ExportTraceServiceRequest) -> list[Span]:
    """Return every mutable span in one request."""
    return [
        span
        for resource in request.resource_spans
        for scope in resource.scope_spans
        for span in scope.spans
    ]


def _write_request(path: Path, request: ExportTraceServiceRequest) -> None:
    """Replace one test capture with mutated official protobuf bytes."""
    path.write_bytes(request.SerializeToString())
    path.chmod(0o600)


def _adjust_identity_receipt(
    source: Path,
    target: Path,
    request: ExportTraceServiceRequest,
) -> Path:
    """Publish a valid receipt for deliberately changed parent identities."""
    rows = tuple(
        (
            span.trace_id.hex(),
            span.span_id.hex(),
            span.parent_span_id.hex(),
            span.name,
            int(span.start_time_unix_nano),
            int(span.end_time_unix_nano),
        )
        for span in _spans(request)
    )
    receipt = replace(
        read_export_receipt(source),
        span_identity_sha256=span_identity_sha256(rows),
    )
    return write_export_receipt(target, receipt)


def test_direct_validator_records_clock_warning_and_honest_flags(
    tmp_path: Path,
    valid_evidence: ValidEvidence,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify the public script main and its warning-visible verdict."""
    evidence = copy_evidence(valid_evidence, tmp_path)
    out = tmp_path / "verdict.json"
    code = run_validator(
        monkeypatch,
        evidence,
        out,
        "--skew-warn-seconds",
        "1",
        clock_specs=(f"{HUB_A}=1.5", f"{HUB_B}=0"),
    )

    assert code == 0
    verdict = json.loads(out.read_text(encoding="utf-8"))
    assert verdict["clock_warnings"] == [f"{HUB_A} offline clock skew +1.500000s exceeds 1.000000s"]
    assert verdict["collector_protocol_capture_bound"] is True
    assert verdict["federated_trace_proven"] is True
    assert verdict["attribute_profile"] == "structural"
    assert verdict["sensitive_attributes_allowed"] is False
    assert verdict["physical_host_separation_proven"] is False
    assert verdict["collector_visualisation_proven"] is False


@pytest.mark.parametrize("failure", ("receipt-mode", "capture-mode", "empty", "protobuf"))
def test_validator_refuses_unsafe_or_malformed_evidence_files(
    tmp_path: Path,
    valid_evidence: ValidEvidence,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str,
) -> None:
    """Reject unsafe receipt/capture modes and invalid protocol bytes."""
    evidence = copy_evidence(valid_evidence, tmp_path)
    if failure == "receipt-mode":
        evidence.receipt.chmod(0o644)
    elif failure == "capture-mode":
        evidence.capture.chmod(0o644)
    elif failure == "empty":
        evidence.capture.write_bytes(b"")
    else:
        evidence.capture.write_bytes(b"\xff\x00not-otlp")
    if failure != "capture-mode":
        evidence.capture.chmod(0o600)

    out = tmp_path / "verdict.json"
    assert run_validator(monkeypatch, evidence, out) == 2
    assert "error:" in capsys.readouterr().err
    assert not out.exists()


@pytest.mark.parametrize(
    ("failure", "message"),
    (
        ("span-count", "span count"),
        ("invalid-id", "invalid trace or span id"),
        ("duplicate-id", "repeats a trace/span identity"),
    ),
)
def test_validator_refuses_span_count_and_identity_corruption(
    tmp_path: Path,
    valid_evidence: ValidEvidence,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str,
    message: str,
) -> None:
    """Reject missing spans, malformed ids, and global identity collisions."""
    evidence = copy_evidence(valid_evidence, tmp_path)
    request = _request(evidence.capture)
    spans = _spans(request)
    if failure == "span-count":
        del request.resource_spans[0].scope_spans[0].spans[-1]
    elif failure == "invalid-id":
        spans[0].trace_id = b"\x01" * 15
    else:
        spans[1].trace_id = spans[0].trace_id
        spans[1].span_id = spans[0].span_id
    _write_request(evidence.capture, request)

    assert run_validator(monkeypatch, evidence, tmp_path / "verdict.json") == 2
    assert message in capsys.readouterr().err


@pytest.mark.parametrize(
    ("failure", "message"),
    (
        ("missing-service", "omits service.name"),
        ("wrong-service", "service.name does not match"),
        ("duplicate-resource", "repeats attribute 'service.name'"),
    ),
)
def test_validator_refuses_resource_service_corruption(
    tmp_path: Path,
    valid_evidence: ValidEvidence,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str,
    message: str,
) -> None:
    """Require one exact service identity on every resource envelope."""
    evidence = copy_evidence(valid_evidence, tmp_path)
    request = _request(evidence.capture)
    attributes = request.resource_spans[0].resource.attributes
    service = next(attribute for attribute in attributes if attribute.key == "service.name")
    if failure == "missing-service":
        attributes.remove(service)
    elif failure == "wrong-service":
        service.value.string_value = "other-service"
    else:
        duplicate = attributes.add()
        duplicate.CopyFrom(service)
    _write_request(evidence.capture, request)

    assert run_validator(monkeypatch, evidence, tmp_path / "verdict.json") == 2
    assert message in capsys.readouterr().err


def test_validator_rejects_sensitive_keys_in_structural_capture(
    tmp_path: Path,
    valid_evidence: ValidEvidence,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Enforce default privacy on the raw collector protobuf boundary."""
    evidence = copy_evidence(valid_evidence, tmp_path)
    request = _request(evidence.capture)
    claim = next(span for span in _spans(request) if span.name == "claim consumer")
    attribute = claim.attributes.add()
    attribute.key = "synapse.owner"
    attribute.value.string_value = "unexpected-seat"
    _write_request(evidence.capture, request)

    assert run_validator(monkeypatch, evidence, tmp_path / "verdict.json") == 2
    assert "structural OTel projection contains sensitive attributes" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("failure", "message"),
    (
        ("hub", "hub ids do not match"),
        ("trace-count", "trace count does not match"),
        ("federation-link", "federation-link count does not match"),
        ("span-digest", "span-identity SHA-256 does not match"),
        ("projection-attribute", "projection SHA-256 does not match"),
        ("projection-link-detail", "projection SHA-256 does not match"),
        ("projection-status", "projection SHA-256 does not match"),
    ),
)
def test_validator_refuses_receipt_to_capture_semantic_mismatch(
    tmp_path: Path,
    valid_evidence: ValidEvidence,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str,
    message: str,
) -> None:
    """Bind hub, trace, link, and stable identity semantics to the receipt."""
    evidence = copy_evidence(valid_evidence, tmp_path)
    request = _request(evidence.capture)
    spans = _spans(request)
    if failure == "hub":
        attribute = next(
            attribute
            for span in spans
            for attribute in span.attributes
            if attribute.key == "synapse.hub_id"
        )
        attribute.value.string_value = "unknown-hub"
    elif failure == "trace-count":
        spans[-1].trace_id = b"\xfe" * 16
    elif failure == "federation-link":
        for span in spans:
            for link in span.links:
                for attribute in link.attributes:
                    if attribute.key == "synapse.relation":
                        attribute.value.string_value = "dependency"
    elif failure == "span-digest":
        spans[-1].name = "changed span name"
    elif failure == "projection-attribute":
        attribute = next(
            attribute
            for span in spans
            for attribute in span.attributes
            if attribute.key == "synapse.status"
        )
        attribute.value.string_value = "changed-status"
    elif failure == "projection-link-detail":
        detail = next(
            attribute
            for span in spans
            for link in span.links
            for attribute in link.attributes
            if attribute.key == "synapse.detail"
        )
        detail.value.string_value = "changed-detail"
    else:
        spans[0].status.code = Status.STATUS_CODE_ERROR
    _write_request(evidence.capture, request)

    assert run_validator(monkeypatch, evidence, tmp_path / "verdict.json") == 2
    assert message in capsys.readouterr().err


@pytest.mark.parametrize("failure", ("parent", "link"))
def test_validator_refuses_unresolved_parent_or_link_context(
    tmp_path: Path,
    valid_evidence: ValidEvidence,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str,
) -> None:
    """Require every OTel reference to resolve within the accepted batch."""
    copied = copy_evidence(valid_evidence, tmp_path)
    request = _request(copied.capture)
    spans = _spans(request)
    receipt = copied.receipt
    if failure == "parent":
        child = next(span for span in spans if span.parent_span_id)
        child.parent_span_id = b"\xfd" * 8
        receipt = _adjust_identity_receipt(
            copied.receipt,
            tmp_path / "adjusted-receipt.json",
            request,
        )
    else:
        linked = next(link for span in spans for link in span.links)
        linked.span_id = b"\xfc" * 8
    _write_request(copied.capture, request)
    evidence = ValidEvidence(receipt=receipt, capture=copied.capture)

    assert run_validator(monkeypatch, evidence, tmp_path / "verdict.json") == 2
    assert f"collector {failure}" in capsys.readouterr().err


@pytest.mark.parametrize(
    "clock_specs",
    (
        (f"{HUB_A}=0",),
        (f"{HUB_A}=0", f"{HUB_A}=1", f"{HUB_B}=0"),
        (f"{HUB_A}=0", "unknown=0"),
        (f"{HUB_A}=bad", f"{HUB_B}=0"),
        (f"{HUB_A}=nan", f"{HUB_B}=0"),
    ),
)
def test_validator_refuses_incomplete_ambiguous_or_nonfinite_clocks(
    tmp_path: Path,
    valid_evidence: ValidEvidence,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    clock_specs: tuple[str, ...],
) -> None:
    """Require exactly one finite offline measurement for every receipt hub."""
    evidence = copy_evidence(valid_evidence, tmp_path)
    code = run_validator(
        monkeypatch,
        evidence,
        tmp_path / "verdict.json",
        clock_specs=clock_specs,
    )
    assert code == 2
    assert "clock skew" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("extra", "host_label", "message"),
    (
        (("--skew-warn-seconds", "-1"), "collector-host", "finite non-negative"),
        (("--skew-warn-seconds", "nan"), "collector-host", "finite non-negative"),
        ((), " ", "host label"),
    ),
)
def test_validator_refuses_invalid_threshold_or_host_label(
    tmp_path: Path,
    valid_evidence: ValidEvidence,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    extra: tuple[str, ...],
    host_label: str,
    message: str,
) -> None:
    """Reject non-finite bounds and unidentifiable capture hosts."""
    evidence = copy_evidence(valid_evidence, tmp_path)
    code = run_validator(
        monkeypatch,
        evidence,
        tmp_path / "verdict.json",
        *extra,
        host_label=host_label,
    )
    assert code == 2
    assert message in capsys.readouterr().err


def test_validator_preserves_existing_output_and_refuses_symlinked_parent(
    tmp_path: Path,
    valid_evidence: ValidEvidence,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Keep existing or redirected verdict targets untouched."""
    evidence = copy_evidence(valid_evidence, tmp_path)
    existing = tmp_path / "existing.json"
    existing.write_text("keep", encoding="utf-8")
    assert run_validator(monkeypatch, evidence, existing) == 2
    assert existing.read_text(encoding="utf-8") == "keep"
    assert "new-only create" in capsys.readouterr().err

    real = tmp_path / "real"
    real.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    assert run_validator(monkeypatch, evidence, alias / "verdict.json") == 2
    assert "real existing directory" in capsys.readouterr().err
    assert not (real / "verdict.json").exists()
