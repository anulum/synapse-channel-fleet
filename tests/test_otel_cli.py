# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — federated OTel CLI contracts
"""Drive parser, export sequencing, errors, and offline verification."""

from __future__ import annotations

import argparse
import json
from dataclasses import replace
from pathlib import Path

import pytest
from synapse_channel.core.causality_otel import OtelProjection
from synapse_channel.core.journal import EventKind

from otel_test_support import HUB_A, HUB_B, NOW, stored, write_federated_state
from synapse_fleet.fleet_cli_parser import build_parser
from synapse_fleet.otel_cli import _positive_finite, collector_trace_endpoint, run_otel_command
from synapse_fleet.otel_privacy import SENSITIVE_SPAN_ATTRIBUTES, OtelAttributeProfile
from synapse_fleet.otel_receipt_io import read_export_receipt, write_export_receipt


def _export_args(state: Path, receipt: Path, *extra: str) -> argparse.Namespace:
    return build_parser().parse_args(
        [
            "otel",
            "export",
            "--state-dir",
            str(state),
            "--endpoint",
            "http://collector.test:4318/tenant",
            "--receipt",
            str(receipt),
            "--require-federation-link",
            *extra,
        ]
    )


def test_export_pushes_exact_projection_then_publishes_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Bind the accepted projection to a verifiable owner-only receipt."""
    state = tmp_path / "state"
    write_federated_state(state)
    receipt_path = tmp_path / "receipt.json"
    seen: list[tuple[str, float, int]] = []

    def push(projection: OtelProjection, endpoint: str, *, timeout: float) -> int:
        seen.append((endpoint, timeout, len(projection.spans)))
        assert projection.service_name == "synapse-channel-fleet"
        assert all(
            SENSITIVE_SPAN_ATTRIBUTES.isdisjoint(dict(span.attributes)) for span in projection.spans
        )
        return len(projection.spans)

    code = run_otel_command(
        _export_args(state, receipt_path),
        clock=lambda: NOW,
        pusher=push,
    )

    assert code == 0
    assert seen == [("http://collector.test:4318/tenant/v1/traces", 10.0, 9)]
    receipt = read_export_receipt(receipt_path)
    assert receipt.span_count == 9
    assert receipt.federation_link_count == 1
    assert receipt.attribute_profile is OtelAttributeProfile.STRUCTURAL
    assert receipt.collector_base == "http://collector.test:4318/tenant"
    output = capsys.readouterr().out
    assert "9 spans / 2 traces / 1 federation links" in output
    assert "profile=structural" in output
    assert "physical" not in output


def test_diagnostic_profile_is_explicit_and_receipt_bound(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Carry the explicit diagnostic opt-in through push and receipt output."""
    state = tmp_path / "state"
    write_federated_state(state)
    receipt_path = tmp_path / "receipt.json"

    def push(projection: OtelProjection, endpoint: str, *, timeout: float) -> int:
        assert endpoint.endswith("/v1/traces") and timeout > 0
        claim = next(span for span in projection.spans if span.name == "claim consumer")
        assert dict(claim.attributes)["synapse.owner"] == "agent-b"
        return len(projection.spans)

    args = _export_args(
        state,
        receipt_path,
        "--attribute-profile",
        "diagnostic",
    )
    assert run_otel_command(args, clock=lambda: NOW, pusher=push) == 0

    receipt = read_export_receipt(receipt_path)
    assert receipt.attribute_profile is OtelAttributeProfile.DIAGNOSTIC
    assert "profile=diagnostic" in capsys.readouterr().out


def test_json_export_prints_the_same_published_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Compare the JSON command result with the persisted receipt."""
    state = tmp_path / "state"
    write_federated_state(state)
    receipt_path = tmp_path / "receipt.json"

    def push(projection: OtelProjection, endpoint: str, *, timeout: float) -> int:
        assert endpoint.endswith("/v1/traces")
        assert timeout == 2.5
        return len(projection.spans)

    args = _export_args(
        state,
        receipt_path,
        "--timeout",
        "2.5",
        "--service-name",
        "fleet-site-a",
        "--json",
    )
    assert run_otel_command(args, clock=lambda: NOW, pusher=push) == 0

    assert json.loads(capsys.readouterr().out) == read_export_receipt(receipt_path).to_dict()


def test_known_receipt_collision_fails_before_remote_push(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Keep an occupied receipt intact without contacting the collector."""
    state = tmp_path / "state"
    write_federated_state(state)
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text("keep", encoding="utf-8")
    called = False

    def push(projection: OtelProjection, endpoint: str, *, timeout: float) -> int:
        nonlocal called
        assert projection.spans
        assert endpoint.endswith("/v1/traces")
        called = True
        return int(timeout)

    assert run_otel_command(_export_args(state, receipt_path), pusher=push) == 1
    assert called is False
    assert receipt_path.read_text(encoding="utf-8") == "keep"
    assert "already exists" in capsys.readouterr().err


def test_export_refuses_no_federation_link_before_pusher(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Refuse a graph without cross-hub links before its network export."""
    logs = {
        HUB_A: (stored(1, NOW - 4, EventKind.CLAIM, task_id="a", status="claimed"),),
        HUB_B: (stored(1, NOW - 3, EventKind.CLAIM, task_id="b", status="claimed"),),
    }
    state = tmp_path / "state"
    write_federated_state(state, logs=logs)

    def must_not_push(projection: OtelProjection, endpoint: str, *, timeout: float) -> int:
        assert projection.spans
        raise AssertionError(f"unexpected push to {endpoint} at timeout {timeout}")

    code = run_otel_command(
        _export_args(state, tmp_path / "receipt.json"),
        clock=lambda: NOW,
        pusher=must_not_push,
    )
    assert code == 1
    assert "no recorded cross-hub edge" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("endpoint", "match"),
    [
        ("collector:4318", "absolute http"),
        (" ftp://collector", "whitespace"),
        ("http://u:p@collector", "embed credentials"),
        ("http://collector?token=x", "query string"),
        ("http://collector/#fragment", "query string"),
        ("http://collector:bad", "port is invalid"),
        ("http://collector/v1/traces", "omit the signal suffix"),
        ("http://collector/v1/metrics/", "omit the signal suffix"),
    ],
)
def test_collector_endpoint_validation_is_fail_closed(endpoint: str, match: str) -> None:
    """Reject credentials, malformed ports and signal-specific collector URLs."""
    with pytest.raises(ValueError, match=match):
        collector_trace_endpoint(endpoint)


@pytest.mark.parametrize("value", (True, "10"))
def test_positive_finite_refuses_non_numeric_values(value: object) -> None:
    """Reject booleans and strings before normalising CLI numeric bounds."""
    with pytest.raises(ValueError, match="timeout must be a positive finite number"):
        _positive_finite(value, "timeout")


@pytest.mark.parametrize(
    "extra",
    [
        ("--timeout", "0"),
        ("--timeout", "nan"),
        ("--service-name", " "),
        ("--max-nodes", "-1"),
    ],
)
def test_invalid_export_configuration_returns_two_before_push(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    extra: tuple[str, str],
) -> None:
    """Refuse invalid operator bounds without a network request or raw error text."""
    state = tmp_path / "state"
    write_federated_state(state)

    def must_not_push(projection: OtelProjection, endpoint: str, *, timeout: float) -> int:
        assert projection.spans
        raise AssertionError(f"unexpected push to {endpoint} at timeout {timeout}")

    code = run_otel_command(
        _export_args(state, tmp_path / "receipt.json", *extra),
        clock=lambda: NOW,
        pusher=must_not_push,
    )
    assert code == 2
    assert capsys.readouterr().err == "error: invalid OTel export configuration\n"


@pytest.mark.parametrize("mode", ["failure", "wrong-count"])
def test_exporter_failure_or_count_mismatch_leaves_no_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], mode: str
) -> None:
    """Keep failed exports unpublished and hide untyped collector exceptions."""
    state = tmp_path / "state"
    write_federated_state(state)
    target = tmp_path / "receipt.json"

    def push(projection: OtelProjection, endpoint: str, *, timeout: float) -> int:
        """Return a short span count or a collector failure for the CLI refusal contract."""
        assert endpoint.endswith("/v1/traces")
        assert timeout > 0
        if mode == "failure":
            raise RuntimeError("PRIVATE_COLLECTOR_FAILURE")
        return len(projection.spans) - 1

    assert run_otel_command(_export_args(state, target), clock=lambda: NOW, pusher=push) == 1
    assert not target.exists()
    error = capsys.readouterr().err
    if mode == "failure":
        assert error == "error: federated OTel export could not be completed\n"
    else:
        assert error == "error: Core OTLP exporter returned an inconsistent span count\n"


def test_offline_verify_enforces_exact_hubs_and_federation_link(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify exact hub membership and refuse duplicate hub expectations."""
    state = tmp_path / "state"
    write_federated_state(state)
    export = tmp_path / "receipt.json"

    def push(projection: OtelProjection, endpoint: str, *, timeout: float) -> int:
        assert endpoint.endswith("/v1/traces")
        return len(projection.spans) if timeout > 0 else 0

    assert run_otel_command(_export_args(state, export), clock=lambda: NOW, pusher=push) == 0
    capsys.readouterr()
    verify = build_parser().parse_args(
        [
            "otel",
            "verify",
            "--receipt",
            str(export),
            "--expect-hub",
            HUB_B,
            "--expect-hub",
            HUB_A,
            "--require-federation-link",
        ]
    )

    assert run_otel_command(verify) == 0
    verify_output = capsys.readouterr().out
    assert "profile=structural" in verify_output
    assert "physical=false visualisation=false" in verify_output

    wrong = build_parser().parse_args(
        ["otel", "verify", "--receipt", str(export), "--expect-hub", HUB_A]
    )
    assert run_otel_command(wrong) == 1
    assert "exact expected set" in capsys.readouterr().err

    duplicate = build_parser().parse_args(
        [
            "otel",
            "verify",
            "--receipt",
            str(export),
            "--expect-hub",
            HUB_A,
            "--expect-hub",
            HUB_A,
        ]
    )
    assert run_otel_command(duplicate) == 1
    assert "only once" in capsys.readouterr().err


def test_offline_verify_json_and_zero_link_refusal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Render the verified receipt and enforce an explicitly requested link."""
    from otel_test_support import sample_receipt

    receipt = replace(sample_receipt(tmp_path / "state"), federation_link_count=0)
    path = tmp_path / "receipt.json"
    write_export_receipt(path, receipt)
    args = build_parser().parse_args(["otel", "verify", "--receipt", str(path), "--json"])
    assert run_otel_command(args) == 0
    assert json.loads(capsys.readouterr().out) == receipt.to_dict()

    required = build_parser().parse_args(
        ["otel", "verify", "--receipt", str(path), "--require-federation-link"]
    )
    assert run_otel_command(required) == 1
    assert "no cross-hub" in capsys.readouterr().err


def test_otel_cli_live_and_allow_pruned_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exercise otel export --live and --allow-pruned beside a held writer lock, then verify."""
    from synapse_fleet.journal_policy import JournalPolicy
    from synapse_fleet.journal_retention import prune_before_checkpoint

    state = tmp_path / "state"
    journal = write_federated_state(
        state,
        policy=JournalPolicy(segment_max_events=1, segment_max_bytes=1_000_000),
    )

    def push(projection: OtelProjection, endpoint: str, *, timeout: float) -> int:
        assert endpoint.endswith("/v1/traces") and timeout > 0
        return len(projection.spans)

    # 1. --live exports while writer_lock is actively held by a running daemon
    live_receipt = tmp_path / "live-receipt.json"
    with journal.writer_lock("live-daemon"):
        assert (
            run_otel_command(_export_args(state, live_receipt), clock=lambda: NOW, pusher=push) == 1
        )
        capsys.readouterr()
        assert (
            run_otel_command(
                _export_args(state, live_receipt, "--live"),
                clock=lambda: NOW,
                pusher=push,
            )
            == 0
        )
    capsys.readouterr()
    assert read_export_receipt(live_receipt).span_count == 9

    # 2. Prune history, append post-prune events, and export with --live --allow-pruned
    with journal.writer_lock("prune-window"):
        journal.create_checkpoint(clock=lambda: NOW - 5)
        reports = prune_before_checkpoint(journal)
        pruned_by_peer = {report.peer_id: report.base_last_seq for report in reports}
        journal.append_events(
            HUB_A,
            [stored(pruned_by_peer[HUB_A] + 1, NOW - 3, EventKind.CLAIM, task_id="post-a")],
        )
        journal.append_events(
            HUB_B,
            [stored(pruned_by_peer[HUB_B] + 1, NOW - 2, EventKind.CLAIM, task_id="post-b")],
        )
    status_path = state / "status.json"
    status_doc = json.loads(status_path.read_text(encoding="utf-8"))
    for peer_row in status_doc["peers"]:
        peer_row["cursor"] = pruned_by_peer[peer_row["peer_id"]] + 1
    status_path.write_text(json.dumps(status_doc), encoding="utf-8")

    pruned_receipt = tmp_path / "pruned-receipt.json"
    pruned_args = build_parser().parse_args(
        [
            "otel",
            "export",
            "--state-dir",
            str(state),
            "--endpoint",
            "http://collector.test:4318",
            "--receipt",
            str(pruned_receipt),
            "--live",
            "--allow-pruned",
        ]
    )
    with journal.writer_lock("live-daemon"):
        assert run_otel_command(pruned_args, clock=lambda: NOW, pusher=push) == 0
    capsys.readouterr()
    loaded = read_export_receipt(pruned_receipt)
    assert all(hub.pruned_through_seq == pruned_by_peer[hub.hub_id] for hub in loaded.hubs)

    verify_args = build_parser().parse_args(
        [
            "otel",
            "verify",
            "--receipt",
            str(pruned_receipt),
            "--expect-hub",
            HUB_A,
            "--expect-hub",
            HUB_B,
        ]
    )
    assert run_otel_command(verify_args) == 0
    assert "verified federated OTel receipt" in capsys.readouterr().out
