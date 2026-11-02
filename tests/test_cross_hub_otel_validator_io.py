# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub federated OTel validator I/O boundary regressions
"""Exercise fail-closed file, cleanup, and script-entry boundaries."""

from __future__ import annotations

import os
import runpy
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import NoReturn, cast

import pytest

from cross_hub_otel_validator_test_support import (
    VALIDATOR,
    VALIDATOR_ERROR,
    VALIDATOR_FINITE_NONNEGATIVE,
    VALIDATOR_MAIN,
    VALIDATOR_OWNER_FILE,
    VALIDATOR_PATH,
    ValidEvidence,
    copy_evidence,
    run_validator,
)
from cross_hub_otel_validator_test_support import (
    valid_evidence as valid_evidence_fixture,  # noqa: F401 - pytest fixture discovery
)
from otel_test_support import HUB_A, HUB_B


@pytest.fixture(name="valid_evidence")
def _valid_evidence_alias(request: pytest.FixtureRequest) -> ValidEvidence:
    """Expose the shared module-scoped fixture under its semantic name."""
    evidence = request.getfixturevalue("valid_evidence_fixture")
    if not isinstance(evidence, ValidEvidence):
        raise TypeError("shared valid-evidence fixture returned an invalid value")
    return evidence


@pytest.mark.parametrize(
    ("failure", "message"),
    (
        ("missing", "collector capture is unavailable"),
        ("directory", "collector capture must be a regular non-symlink file"),
    ),
)
def test_validator_refuses_missing_or_non_regular_capture(
    tmp_path: Path,
    valid_evidence: ValidEvidence,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str,
    message: str,
) -> None:
    """Require one available regular collector-capture file."""
    evidence = copy_evidence(valid_evidence, tmp_path)
    evidence.capture.unlink()
    if failure == "directory":
        evidence.capture.mkdir(mode=0o600)

    out = tmp_path / "verdict.json"
    assert run_validator(monkeypatch, evidence, out) == 2
    assert message in capsys.readouterr().err
    assert not out.exists()


@pytest.mark.parametrize("failure", ("changed", "unreadable"))
def test_validator_refuses_capture_read_races_and_io_failures(
    tmp_path: Path,
    valid_evidence: ValidEvidence,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str,
) -> None:
    """Fail closed if an opened capture changes or cannot be read."""
    evidence = copy_evidence(valid_evidence, tmp_path)
    validator_os = cast("ModuleType", VALIDATOR["os"])
    if failure == "changed":
        real_identity = cast(
            "Callable[[os.stat_result], tuple[int, int, int, int, int]]",
            VALIDATOR["_file_identity"],
        )
        calls = 0

        def changing_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int]:
            nonlocal calls
            calls += 1
            identity = real_identity(metadata)
            if calls == 1:
                return identity
            return (*identity[:-1], identity[-1] + 1)

        monkeypatch.setitem(VALIDATOR_MAIN.__globals__, "_file_identity", changing_identity)
        assert run_validator(monkeypatch, evidence, tmp_path / "verdict.json") == 2
        assert "changed" in capsys.readouterr().err
        return

    def unreadable(*_args: object, **_kwargs: object) -> NoReturn:
        raise OSError("forced capture read failure")

    monkeypatch.setattr(validator_os, "fdopen", unreadable)
    with pytest.raises(VALIDATOR_ERROR, match="collector capture is unreadable"):
        VALIDATOR_OWNER_FILE(evidence.capture, 64 * 1024 * 1024, "collector capture")


def test_validator_refuses_non_numeric_internal_threshold() -> None:
    """Keep the numeric guard fail-closed for non-CLI callers too."""
    with pytest.raises(VALIDATOR_ERROR, match="finite non-negative"):
        VALIDATOR_FINITE_NONNEGATIVE(True, "warning threshold")


def test_validator_removes_partial_verdict_after_write_failure(
    tmp_path: Path,
    valid_evidence: ValidEvidence,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Never retain a partial verdict when serialization fails."""
    evidence = copy_evidence(valid_evidence, tmp_path)
    validator_json = cast("ModuleType", VALIDATOR["json"])

    def failed_dump(*_args: object, **_kwargs: object) -> NoReturn:
        raise OSError("forced verdict write failure")

    monkeypatch.setattr(validator_json, "dump", failed_dump)
    out = tmp_path / "partial.json"

    assert run_validator(monkeypatch, evidence, out) == 2
    assert "forced verdict write failure" in capsys.readouterr().err
    assert not out.exists()


def test_validator_module_entrypoint_exits_with_main_result(
    tmp_path: Path,
    valid_evidence: ValidEvidence,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise the shipped script's direct ``__main__`` boundary."""
    evidence = copy_evidence(valid_evidence, tmp_path)
    out = tmp_path / "entrypoint-verdict.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            str(VALIDATOR_PATH),
            "--receipt",
            str(evidence.receipt),
            "--collector-capture",
            str(evidence.capture),
            "--host-label",
            "collector-host",
            "--clock-skew",
            f"{HUB_A}=0",
            "--clock-skew",
            f"{HUB_B}=0",
            "--out",
            str(out),
        ],
    )

    with pytest.raises(SystemExit) as raised:
        runpy.run_path(str(VALIDATOR_PATH), run_name="__main__")

    assert raised.value.code == 0
    assert out.is_file()
