# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub federated OTel shell-boundary regressions
"""Exercise the shipped phase parser and sourced safety boundary."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from hang_guard import HANG_GUARD_SECONDS

ROOT = Path(__file__).resolve().parents[1]
BASH = Path("/usr/bin/bash")
SCRIPT = ROOT / "demos" / "cross-hub" / "otel_federated_trace.sh"
COMMON = ROOT / "demos" / "cross-hub" / "otel_federated_trace_common.sh"


def _run(*arguments: str) -> subprocess.CompletedProcess[str]:
    """Run one shipped ceremony command without raising on refusal."""
    return subprocess.run(
        [str(BASH), str(SCRIPT), *arguments],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )


@pytest.mark.parametrize(
    "option",
    ("--token", "--token-file", "--collector-command", "--collector-header"),
)
def test_script_refuses_secret_and_collector_command_injection(option: str) -> None:
    """Keep credentials, headers, and arbitrary commands outside the script."""
    result = _run("export", option, "unsafe")
    assert result.returncode == 2
    assert "is forbidden" in result.stderr


def test_common_library_refuses_direct_execution() -> None:
    """Keep the safety library from becoming an unreviewed second CLI."""
    result = subprocess.run(
        [str(BASH), str(COMMON)],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert result.returncode == 2
    assert "must be sourced" in result.stderr


@pytest.mark.parametrize("value", ["", "/tmp/retired-validator.py"])
def test_script_refuses_the_former_validator_override_name(value: str) -> None:
    """Refuse both empty and nonempty retired overrides with the current setting."""
    result = subprocess.run(
        [str(BASH), str(SCRIPT), "export"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        env={"PATH": "/usr/bin:/bin", "OTEL_D3_VALIDATOR": value},
    )
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr == (
        "error: retired validator override is set. Use OTEL_CROSS_HUB_VALIDATOR instead.\n"
    )


def test_script_refuses_duplicate_and_phase_foreign_options() -> None:
    """Reject ambiguous repeats and options outside a phase allowlist."""
    duplicate = _run("offline", "--out", "one", "--out", "two")
    assert duplicate.returncode == 2
    assert "may be supplied only once" in duplicate.stderr

    foreign = _run("offline", "--fleet-config", "fleet.json")
    assert foreign.returncode == 2
    assert "is not valid for offline" in foreign.stderr


def test_export_refuses_unsafe_or_duplicate_hub_id() -> None:
    """Require two unique bounded hub labels before any Fleet command runs."""
    duplicate = _run(
        "export",
        "--hub",
        "hub-a",
        "--hub",
        "hub-a",
        "--fleet-bin",
        "/usr/bin/true",
    )
    assert duplicate.returncode == 2
    assert "duplicate --hub" in duplicate.stderr

    unsafe = _run(
        "export",
        "--hub",
        "hub-a",
        "--hub",
        "../hub-b",
        "--fleet-bin",
        "/usr/bin/true",
    )
    assert unsafe.returncode == 2
    assert "unsafe hub id" in unsafe.stderr


def test_export_accepts_only_bounded_attribute_profiles() -> None:
    """Reject an unbounded sensitive-data mode before sync or export starts."""
    invalid = _run(
        "export",
        "--hub",
        "hub-a",
        "--hub",
        "hub-b",
        "--fleet-bin",
        "/usr/bin/true",
        "--attribute-profile",
        "full",
    )
    assert invalid.returncode == 2
    assert "must be structural or diagnostic" in invalid.stderr

    foreign = _run("offline", "--attribute-profile", "diagnostic")
    assert foreign.returncode == 2
    assert "is not valid for offline" in foreign.stderr


def test_offline_refuses_interpreter_without_fleet_otel_dependencies(tmp_path: Path) -> None:
    """Give a bounded dependency error before invoking the verifier."""
    result = _run(
        "offline",
        "--receipt",
        str(tmp_path / "receipt.json"),
        "--collector-capture",
        str(tmp_path / "request.pb"),
        "--host-label",
        "offline-host",
        "--clock-skew",
        "hub-a=0",
        "--clock-skew",
        "hub-b=0",
        "--out",
        str(tmp_path / "verdict.json"),
        "--python-bin",
        "/usr/bin/false",
    )
    assert result.returncode == 2
    assert "offline Python must contain SYNAPSE Fleet with the otel extra" in result.stderr
    assert not (tmp_path / "verdict.json").exists()


def test_help_names_interpreter_and_evidence_boundaries() -> None:
    """Keep required dependencies and prohibited secrets operator-visible."""
    result = _run("help")
    assert result.returncode == 0
    prose = " ".join(result.stdout.split())
    assert "--python-bin" in result.stdout
    assert "--attribute-profile structural|diagnostic" in result.stdout
    assert "structural profile is the default" in prose
    assert "installed Fleet package and its otel extra" in result.stdout
    assert "Raw tokens, token files, arbitrary collector commands" in prose
