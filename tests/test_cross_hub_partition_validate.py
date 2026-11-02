# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub evidence CLI regressions
"""Exercise parser routing, error rendering, and new-only output behavior."""

from __future__ import annotations

import runpy
import sys
from pathlib import Path

import pytest

from cross_hub_partition_contract_support import offline_args, valid_receipts
from cross_hub_partition_imports import DEMO_DIR, build_parser, main


def test_parser_requires_a_named_action() -> None:
    """Refuse an invocation that does not select a phase contract."""
    with pytest.raises(SystemExit) as failure:
        build_parser().parse_args([])
    assert failure.value.code == 2


def test_script_entrypoint_routes_through_the_same_parser(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Execute the shipped Python file as ``__main__`` and render help."""
    validator = DEMO_DIR / "partition_drill_validate.py"
    monkeypatch.setattr(sys, "argv", [str(validator), "--help"])
    with pytest.raises(SystemExit) as exit_status:
        runpy.run_path(str(validator), run_name="__main__")
    assert exit_status.value.code == 0
    assert "{baseline,peer-release,partition,heal,offline}" in capsys.readouterr().out


def test_cli_renders_evidence_errors_without_creating_output(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Return two and preserve the destination when receipt input is missing."""
    output = tmp_path / "missing-verdict.json"
    arguments = [
        "offline",
        "--baseline",
        str(tmp_path / "missing-baseline.json"),
        "--peer-release",
        str(tmp_path / "missing-release.json"),
        "--partition",
        str(tmp_path / "missing-partition.json"),
        "--heal",
        str(tmp_path / "missing-heal.json"),
        "--clock-skew",
        "hub-a=0",
        "--clock-skew",
        "hub-b=0",
        "--out",
        str(output),
    ]
    assert main(arguments) == 2
    assert "error:" in capsys.readouterr().err
    assert not output.exists()


def test_cli_never_replaces_an_existing_verdict(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Validate fully, then refuse publication over an existing destination."""
    receipts = valid_receipts(tmp_path)
    output = tmp_path / "verdict.json"
    output.write_text("preserve", encoding="utf-8")
    assert main(offline_args(receipts, output)) == 2
    assert "must not already exist" in capsys.readouterr().err
    assert output.read_text(encoding="utf-8") == "preserve"
