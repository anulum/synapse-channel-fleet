# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the operator CLI
"""Peer-specific credentials and runtime coordinate admission."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from cli_legacy_support import (
    TransportState,
    _doctor_fleet_config,
    _token_capturing_transport,
)
from cli_legacy_support import (
    fake_transport as fake_transport,
)
from synapse_fleet import cli, doctor_cli
from synapse_fleet.sync_status import SyncStatus, write_status


def test_doctor_config_gives_each_peer_its_own_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Select each configured peer token independently during diagnosis."""
    write_status(tmp_path / "state", SyncStatus("fleet-a", time.time(), []))
    seen = _token_capturing_transport(monkeypatch)
    config = _doctor_fleet_config(
        tmp_path,
        [
            ("hub-b", "ws://peer-b:8876", "token-b-value"),
            ("hub-c", "ws://peer-c:8876", "token-c-value"),
        ],
    )
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer-b:8876",
            "--peer",
            "hub-c=ws://peer-c:8876",
            "--config",
            str(config),
        ]
    )
    assert code == 0
    assert seen == {
        "ws://peer-b:8876": "token-b-value",
        "ws://peer-c:8876": "token-c-value",
    }
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(
    ("local_id", "state_suffix", "peers", "message"),
    [
        ("fleet-other", "state", ("hub-b=ws://peer-b:8876",), "local_id disagrees"),
        ("fleet-a", "other-state", ("hub-b=ws://peer-b:8876",), "state_dir disagrees"),
        ("fleet-a", "state", ("hub-b=ws://substituted:8876",), "URI disagrees"),
        ("fleet-a", "state", ("hub-other=ws://peer-b:8876",), "is absent"),
        (
            "fleet-a",
            "state",
            ("hub-b=ws://peer-b:8876", "hub-b=ws://peer-b:8876"),
            "duplicate id",
        ),
    ],
)
def test_doctor_config_refuses_crosswired_runtime_coordinates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    local_id: str,
    state_suffix: str,
    peers: tuple[str, ...],
    message: str,
) -> None:
    """Reject mismatched identities, paths and endpoints without exposing tokens."""
    seen = _token_capturing_transport(monkeypatch)
    config = _doctor_fleet_config(
        tmp_path,
        [("hub-b", "ws://peer-b:8876", "token-b-value")],
    )

    peer_args = [item for peer in peers for item in ("--peer", peer)]
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / state_suffix),
            "--local-id",
            local_id,
            *peer_args,
            "--config",
            str(config),
        ]
    )

    assert code == 2
    assert seen == {}
    error = capsys.readouterr().err
    assert message in error
    assert "token-b-value" not in error


def test_unconfigured_doctor_refuses_duplicate_peer_ids_before_state_or_transport(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
    """Reject duplicate peer identities before creating state or transport."""
    state = tmp_path / "state"

    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "duplicate=ws://127.0.0.1:9",
            "--peer",
            "duplicate=ws://127.0.0.1:10",
            "--json",
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert "target" not in fake_transport
    assert not state.exists()
    assert captured.out == ""
    assert captured.err == "error: doctor --peer contains duplicate id 'duplicate'\n"


def test_doctor_uses_each_peers_token_file_and_no_other_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Keep an unauthenticated peer from inheriting another peer token."""
    write_status(tmp_path / "state", SyncStatus("fleet-a", time.time(), []))
    seen = _token_capturing_transport(monkeypatch)
    config = _doctor_fleet_config(
        tmp_path,
        [
            ("hub-b", "ws://peer-b:8876", "token-b-value"),
            ("hub-c", "ws://peer-c:8876", None),
        ],
    )
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer-b:8876",
            "--peer",
            "hub-c=ws://peer-c:8876",
            "--config",
            str(config),
        ]
    )
    assert code == 0
    assert seen == {
        "ws://peer-b:8876": "token-b-value",
        "ws://peer-c:8876": None,
    }
    assert "--token" not in capsys.readouterr().err


def test_doctor_bad_config_exits_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Contain an unavailable Fleet configuration as a CLI refusal."""
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            "--config",
            str(tmp_path / "absent.json"),
        ]
    )
    assert code == 2
    assert "unavailable" in capsys.readouterr().err


def test_doctor_rejects_credentials_directory_without_config_before_diagnosis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Reject credential-directory mode without configuration before diagnosis."""

    async def fail_diagnosis(**_kwargs: object) -> None:
        """Refuse any transport diagnosis after a credential-mode error."""
        pytest.fail("doctor must not diagnose after a credential-mode error")

    monkeypatch.setattr(doctor_cli, "diagnose", fail_diagnosis)

    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://127.0.0.1:9",
            "--credentials-dir",
            "/definitely/missing/credentials",
            "--json",
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert captured.err == "error: doctor --credentials-dir requires --config\n"


def test_doctor_unsafe_token_file_exits_two(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Refuse a readable-by-others token file before connection."""
    config = _doctor_fleet_config(tmp_path, [("hub-b", "ws://peer:8876", "token-b-value")])
    (tmp_path / "hub-b.token").chmod(0o644)
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            "--config",
            str(config),
        ]
    )
    assert code == 2
    assert "must use mode" in capsys.readouterr().err
