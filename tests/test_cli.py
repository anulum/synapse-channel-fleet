# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the operator CLI
"""Operator CLI dispatch and argument refusals."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cli_legacy_support import (
    TransportState,
    _licence_args,
)
from cli_legacy_support import (
    fake_transport as fake_transport,
)
from synapse_fleet import cli


def test_status_human_and_json(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
    """Render the same stored cursor through both public status formats."""
    state = tmp_path / "state"
    cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            *_licence_args(tmp_path),
            "--once",
        ]
    )
    capsys.readouterr()

    assert cli.main(["sync", "status", "--state-dir", str(state)]) == 0
    human = capsys.readouterr().out
    assert "local_id: fleet-a" in human
    assert "hub-b: cursor=2" in human

    assert cli.main(["sync", "status", "--state-dir", str(state), "--json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["peers"][0]["peer_id"] == "hub-b"
    assert parsed["peers"][0]["wire_compatibility"] is None


def test_status_without_snapshot_exits_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Return an actionable error when no stored status exists."""
    assert cli.main(["sync", "status", "--state-dir", str(tmp_path / "empty")]) == 1
    assert "no status snapshot" in capsys.readouterr().err


def test_invalid_peer_argument_is_rejected(tmp_path: Path) -> None:
    """Reject a peer argument missing its identity separator."""
    with pytest.raises(SystemExit):
        cli.main(
            ["sync", "run", "--state-dir", str(tmp_path), "--local-id", "a", "--peer", "no-equals"]
        )


def test_invalid_link_configuration_exits_two(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Refuse an HTTP link before constructing the daemon."""
    code = cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(tmp_path),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=http://not-ws",
            "--once",
        ]
    )
    assert code == 2
    assert "ws:// or wss://" in capsys.readouterr().err


def test_main_dispatches_otel_command(monkeypatch: pytest.MonkeyPatch) -> None:
    """Return the result produced by the selected telemetry command."""
    monkeypatch.setattr(cli, "run_otel_command", lambda _args: 17)

    assert cli.main(["otel", "verify", "--receipt", "missing.json"]) == 17
