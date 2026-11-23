# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the operator CLI
"""Public counts-only health and mode contract regressions."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from cli_legacy_support import (
    _event,
)
from synapse_fleet import cli, health_cli
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus, write_status
from synapse_fleet.wire_compatibility import WireCompatibility


def test_health_command_renders_empty_counts_only_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Report empty state as green without exposing telemetry."""
    assert cli.main(["health", "--state-dir", str(tmp_path), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["level"] == "green"
    assert report["peer_count"] == 0
    assert report["telemetry"] == "none"


def test_health_command_renders_text_and_bounds_integrity_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Render text health and contain a journal integrity refusal."""
    assert cli.main(["health", "--state-dir", str(tmp_path)]) == 0
    captured = capsys.readouterr()
    assert "fleet health: green" in captured.out
    assert captured.err == ""

    def fail_health(_state_dir: str | Path) -> None:
        """Reject an unexpected health read after invalid CLI mode selection."""
        raise JournalIntegrityError("injected health refusal")

    monkeypatch.setattr(health_cli, "build_fleet_health", fail_health)
    assert cli.main(["health", "--state-dir", str(tmp_path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: injected health refusal\n"


def _configured_state(tmp_path: Path, *, written_at: float) -> Path:
    """Write a one-peer configuration and a matching status snapshot; return the config."""
    config = tmp_path / "fleet.json"
    config.write_text(
        json.dumps(
            {
                "version": 2,
                "local_id": "secret-local-identity",
                "state_dir": "state",
                "licence_file": "licence.json",
                "licence_trust_store": "licence-trust.json",
                "scheduler": {
                    "max_concurrency": 1,
                    "max_pages": 1,
                    "max_events": 10,
                    "max_peer_seconds": 1.0,
                },
                "peers": [
                    {
                        "id": "secret-peer-name",
                        "uri": "ws://127.0.0.1:8876",
                        "interval": 5.0,
                        "limit": 10,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("secret-peer-name", [_event(1)])
    write_status(
        state,
        SyncStatus(
            local_id="secret-local-identity",
            written_at=written_at,
            peers=[
                PeerSyncStatus(
                    peer_id="secret-peer-name",
                    cursor=1,
                    caught_up=True,
                    wire_compatibility=WireCompatibility(
                        local_version=2,
                        peer_version=2,
                        effective_version=2,
                        warning=None,
                        observed_at=written_at,
                    ),
                )
            ],
        ),
    )
    return config


def test_health_command_configured_readiness_is_counts_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Report configured readiness without disclosing local or peer identities."""
    config = _configured_state(tmp_path, written_at=time.time())

    assert cli.main(["health", "--config", str(config), "--json"]) == 0
    encoded = capsys.readouterr().out
    report = json.loads(encoded)
    assert report["level"] == "green"
    assert report["expected_peers"] == 1
    assert "secret-peer-name" not in encoded
    assert "secret-local-identity" not in encoded


def test_health_command_status_dated_after_the_clock_is_not_ready(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A snapshot written after now (the clock moved back) never makes health green."""
    config = _configured_state(tmp_path, written_at=time.time() + 3600.0)

    assert cli.main(["health", "--config", str(config), "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert (report["level"], report["stale_status"]) == ("red", True)
    assert -3600.0 <= report["status_age_seconds"] < -3500.0


def test_health_command_rejects_two_state_sources(tmp_path: Path) -> None:
    """Refuse ambiguous configured and explicit state coordinates."""
    with pytest.raises(SystemExit):
        cli.main(
            [
                "health",
                "--state-dir",
                str(tmp_path / "state"),
                "--config",
                str(tmp_path / "fleet.json"),
            ]
        )


@pytest.mark.parametrize(
    ("extra_args", "expected_options"),
    [
        (["--credentials-dir", "/definitely/missing"], "--credentials-dir"),
        (["--max-status-age", "300"], "--max-status-age"),
        (
            ["--credentials-dir", "/definitely/missing", "--max-status-age", "300"],
            "--credentials-dir, --max-status-age",
        ),
    ],
)
def test_health_state_mode_rejects_configured_readiness_options_before_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    extra_args: list[str],
    expected_options: str,
) -> None:
    """Reject configured-only health options before touching stored state."""
    reads: list[str | Path] = []
    monkeypatch.setattr(health_cli, "build_fleet_health", reads.append)

    code = cli.main(["health", "--state-dir", str(tmp_path), "--json", *extra_args])

    captured = capsys.readouterr()
    assert code == 2
    assert reads == []  # state health is never read after a mode-contract error
    assert captured.out == ""
    assert captured.err == (
        "error: health --state-dir does not accept configured-readiness options: "
        f"{expected_options}; use --config\n"
    )
