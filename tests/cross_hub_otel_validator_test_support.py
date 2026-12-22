# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — shared cross-hub federated OTel validator test support
"""Build and invoke real cross-hub federated OTel validator evidence."""

from __future__ import annotations

import runpy
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import cast

import pytest

from hang_guard import HANG_GUARD_SECONDS
from otel_test_support import (
    FLEET_BIN,
    HUB_A,
    HUB_B,
    ROOT,
    capturing_collector,
    write_federated_state,
)

VALIDATOR_PATH = ROOT / "demos" / "cross-hub" / "otel_federated_trace_validate.py"
VALIDATOR = runpy.run_path(str(VALIDATOR_PATH))
VALIDATOR_MAIN = cast("Callable[[], int]", VALIDATOR["main"])
VALIDATOR_FINITE_NONNEGATIVE = cast(
    "Callable[[object, str], float]",
    VALIDATOR["_finite_nonnegative"],
)
VALIDATOR_OWNER_FILE = cast(
    "Callable[[Path, int, str], bytes]",
    VALIDATOR["_owner_file"],
)
VALIDATOR_ERROR = cast("type[Exception]", VALIDATOR["CrossHubOtelEvidenceError"])


@dataclass(frozen=True)
class ValidEvidence:
    """One production receipt and its accepted raw OTLP request."""

    receipt: Path
    capture: Path


@pytest.fixture(scope="module")
def valid_evidence(tmp_path_factory: pytest.TempPathFactory) -> ValidEvidence:
    """Create reusable validator input through the packaged export command."""
    root = tmp_path_factory.mktemp("cross-hub-otel-validator")
    now = time.time()
    state = root / "state"
    write_federated_state(state, written_at=now, last_success_at=now)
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
                "--service-name",
                "fleet-otel-validator",
                "--receipt",
                str(receipt),
                "--require-federation-link",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )
    assert result.returncode == 0, result.stdout + result.stderr
    assert receipt.is_file() and capture.is_file()
    return ValidEvidence(receipt=receipt, capture=capture)


def copy_evidence(source: ValidEvidence, root: Path) -> ValidEvidence:
    """Copy valid owner-only inputs before one corruption case."""
    receipt = root / "receipt.json"
    capture = root / "request.pb"
    shutil.copyfile(source.receipt, receipt)
    shutil.copyfile(source.capture, capture)
    receipt.chmod(0o600)
    capture.chmod(0o600)
    return ValidEvidence(receipt=receipt, capture=capture)


def run_validator(
    monkeypatch: pytest.MonkeyPatch,
    evidence: ValidEvidence,
    out: Path,
    *extra: str,
    clock_specs: tuple[str, ...] = (f"{HUB_A}=0", f"{HUB_B}=0"),
    host_label: str = "collector-host",
) -> int:
    """Invoke the production validator main against explicit evidence paths."""
    arguments = [
        str(VALIDATOR_PATH),
        "--receipt",
        str(evidence.receipt),
        "--collector-capture",
        str(evidence.capture),
        "--host-label",
        host_label,
    ]
    for spec in clock_specs:
        arguments.extend(("--clock-skew", spec))
    arguments.extend(("--out", str(out), *extra))
    monkeypatch.setattr(sys, "argv", arguments)
    return VALIDATOR_MAIN()
