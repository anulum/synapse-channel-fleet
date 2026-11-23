# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the operator CLI
"""Public status and peer diagnosis regressions."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from synapse_channel.core.multihub_follower import EventFetcher
from synapse_channel.core.persistence import StoredEvent

from cli_legacy_support import (
    TransportState,
    _pinned_setup,
)
from cli_legacy_support import (
    fake_transport as fake_transport,
)
from synapse_fleet import cli, peer_transport_selection
from synapse_fleet.fleet_cli_parser import build_parser
from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus, write_status
from synapse_fleet.wire_compatibility import WireCompatibility


def test_doctor_healthy_exits_zero(tmp_path: Path, fake_transport: TransportState) -> None:
    """Accept an empty peer response with a fresh status snapshot."""
    write_status(tmp_path / "state", SyncStatus("fleet-a", time.time(), []))
    fake_transport["events"] = []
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
            "hub-b=ws://peer:8876",
        ]
    )
    assert code == 0


def test_doctor_warns_and_exits_one(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
    """Report the exact remote cursor lag when local state is absent."""
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
        ]
    )
    assert code == 1
    out = capsys.readouterr().out
    assert "cursor lag 2 events" in out


def test_doctor_json_output(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
    """Expose healthy peer diagnosis through public JSON output."""
    write_status(tmp_path / "state", SyncStatus("fleet-a", time.time(), []))
    fake_transport["events"] = []
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            "--json",
        ]
    )
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["healthy"] is True
    assert parsed["peers"][0]["peer_id"] == "hub-b"


def test_doctor_invalid_status_exits_one_without_traceback(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
    """Bound malformed snapshot diagnosis to a stable CLI error."""
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    status_path = state / "status.json"
    status_path.write_text(
        '{"local_id":"fleet-a","written_at":1,"peers":{}}',
        encoding="utf-8",
    )
    status_path.chmod(0o600)

    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
        ]
    )

    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert captured.err == "error: sync status snapshot has no peer array\n"
    assert "Traceback" not in captured.err


def test_doctor_unreachable_reports_and_exits_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Label a refused peer connection as unreachable."""

    def fake_network_fetcher(
        uri: str,
        *,
        local_id: str,
        token: str | None = None,
        limit: int | None = None,
        **_kwargs: object,
    ) -> EventFetcher:
        """Record connector arguments and return the test event stream."""

        async def fetch(after_seq: int) -> list[StoredEvent]:
            """Supply the scenario response for the requested journal cursor."""
            raise ConnectionError("refused")

        return fetch

    monkeypatch.setattr(peer_transport_selection, "network_fetcher", fake_network_fetcher)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
        ]
    )
    assert code == 1
    assert "UNREACHABLE" in capsys.readouterr().out


def test_doctor_invalid_link_exits_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Reject an unsupported URI scheme before peer diagnosis."""
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=http://not-ws",
        ]
    )
    assert code == 2
    assert "ws:// or wss://" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("flag", "filename"),
    [
        ("--trust-config", "trust.json"),
        ("--federation-store", "federation.json"),
    ],
)
def test_doctor_trust_inputs_must_be_paired(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], flag: str, filename: str
) -> None:
    """Reject either unpaired trust input before diagnosis."""
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=wss://127.0.0.1:8890",
            flag,
            str(tmp_path / filename),
        ]
    )
    assert code == 2
    captured = capsys.readouterr()
    assert "--trust-config and --federation-store must be used together" in captured.err
    assert captured.out == ""


def test_doctor_bad_trust_config_exits_two(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Return a bounded refusal for an unreadable trust configuration."""
    _certfile, store, _trust = _pinned_setup(tmp_path)
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=wss://127.0.0.1:8890",
            "--federation-store",
            str(store),
            "--trust-config",
            str(tmp_path / "absent.json"),
        ]
    )
    assert code == 2
    assert "trust config unreadable" in capsys.readouterr().err


def test_doctor_parser_carries_the_clock_skew_threshold() -> None:
    """Parse both default and explicit finite clock-skew bounds."""
    parser = build_parser()
    args = parser.parse_args(
        ["doctor", "--state-dir", "s", "--local-id", "a", "--peer", "hub-b=ws://peer:8876"]
    )
    assert args.max_clock_skew == 2.0
    tightened = parser.parse_args(
        [
            "doctor",
            "--state-dir",
            "s",
            "--local-id",
            "a",
            "--peer",
            "hub-b=ws://peer:8876",
            "--max-clock-skew",
            "0.5",
        ]
    )
    assert tightened.max_clock_skew == 0.5


@pytest.mark.parametrize("threshold", ["nan", "inf", "-inf", "-0.1"])
def test_doctor_rejects_invalid_clock_skew_before_transport(
    tmp_path: Path,
    fake_transport: TransportState,
    capsys: pytest.CaptureFixture[str],
    threshold: str,
) -> None:
    """Reject nonfinite or negative clock-skew bounds before connection."""
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            f"--max-clock-skew={threshold}",
            "--json",
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert "target" not in fake_transport
    assert captured.out == ""
    assert captured.err == "error: maximum clock skew must be finite and nonnegative\n"


def test_doctor_renders_stored_wire_warning_without_unreachable_label(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
    """Distinguish stored legacy wire warnings from connection failures."""
    from synapse_fleet.sync_status import SyncStatus, write_status

    fake_transport["events"] = []
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    warning = "peer did not advertise a wire protocol version; using compatibility version 1"
    write_status(
        state,
        SyncStatus(
            local_id="fleet-a",
            written_at=1000.0,
            peers=[
                PeerSyncStatus(
                    peer_id="hub-b",
                    cursor=0,
                    wire_compatibility=WireCompatibility(2, None, 1, warning, 1000.0),
                )
            ],
        ),
    )

    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
        ]
    )

    out = capsys.readouterr().out
    assert code == 1
    assert "wire=local:2/peer:legacy/effective:1 age=" in out
    assert f"! wire compatibility: {warning}" in out
    assert "UNREACHABLE" not in out
