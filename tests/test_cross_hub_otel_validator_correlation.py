# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — offline verification of a correlated federated export
"""The offline validator accepts a correlated capture and refuses a changed contract."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

import pytest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest

from cross_hub_otel_validator_test_support import ValidEvidence, run_validator
from hang_guard import HANG_GUARD_SECONDS
from otel_correlation_test_support import correlated_logs
from otel_test_support import FLEET_BIN, ROOT, capturing_collector, write_federated_state


def _correlated_evidence(root: Path) -> ValidEvidence:
    """Export correlated logs through the packaged command into a raw capture."""
    now = time.time()
    state = root / "state"
    write_federated_state(state, logs=correlated_logs(), written_at=now, last_success_at=now)
    receipt = root / "receipt.json"
    capture = root / "request.pb"
    with capturing_collector(capture) as collector:
        result = subprocess.run(
            [
                str(FLEET_BIN),
                "otel",
                "export",
                "--state-dir",
                str(state),
                "--endpoint",
                collector.base_url,
                "--receipt",
                str(receipt),
                "--require-federation-link",
                "--correlate",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )
    assert result.returncode == 0, result.stdout + result.stderr
    return ValidEvidence(receipt=receipt, capture=capture)


def test_validator_accepts_a_correlated_capture_and_refuses_a_changed_contract(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Numbers, the contract and the receipt's counts survive the offline replay."""
    evidence = _correlated_evidence(tmp_path / "ok")
    receipt = json.loads(evidence.receipt.read_text(encoding="utf-8"))
    assert receipt["correlation_span_count"] == 4
    assert run_validator(monkeypatch, evidence, tmp_path / "ok" / "verdict.json") == 0

    changed = _correlated_evidence(tmp_path / "changed")
    request = ExportTraceServiceRequest()
    request.ParseFromString(changed.capture.read_bytes())
    for resource in request.resource_spans:
        resource.schema_url = ""
        kept = [a for a in resource.resource.attributes if a.key != "synapse.correlation.contract"]
        del resource.resource.attributes[:]
        resource.resource.attributes.extend(kept)
    changed.capture.write_bytes(request.SerializeToString())
    changed.capture.chmod(0o600)
    assert run_validator(monkeypatch, changed, tmp_path / "changed" / "verdict.json") == 2
    assert "an uncorrelated capture cannot carry correlation counts" in capsys.readouterr().err
