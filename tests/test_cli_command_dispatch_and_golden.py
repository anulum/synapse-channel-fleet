# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — golden CLI text and full command dispatch characterisation tests
"""Golden text renderings for doctor and federation list, plus full CLI dispatch tests."""

from __future__ import annotations

import argparse
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest

from synapse_fleet import cli, doctor_cli, federation_cli, peer_transport_selection
from synapse_fleet.cert_lifecycle import RotationState
from synapse_fleet.doctor import DoctorReport, PeerDiagnosis
from synapse_fleet.forward_backlog import ForwardBacklog
from synapse_fleet.live_trust_fetcher import LiveTrustFetcher
from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.wire_compatibility import WireCompatibility

GOLDEN_DOCTOR_NEVER = (
    "local_id: fleet-a  status: never  healthy: False\n"
    "  ! daemon status snapshot missing\n"
    "  hub-b: UNREACHABLE cursor=12 wire=local:2/peer:1/effective:1 age=60s\n"
    "    forward backlog: hub-c=4 (oldest 125s)\n"
    "    ! peer hub-b unreachable\n"
)

GOLDEN_DOCTOR_FUTURE = (
    "local_id: fleet-a  status: 15s in the future  healthy: False\n"
    "  ! daemon status snapshot is in the future\n"
    "  hub-b: rtt=13ms cursor=42 skew=+3.2s\n"
)

GOLDEN_DOCTOR_AGO = (
    "local_id: fleet-a  status: 37s ago  healthy: True\n"
    "  hub-b: rtt=5ms cursor=99 skew=-0.4s wire=local:2/peer:2/effective:2 age=0s\n"
)

GOLDEN_FEDERATION_LIST = (
    "alpha.example: pins=2 keys=1 expiry=never\nbeta.example: pins=1 keys=0 expiry=12.3d REVOKED\n"
)


@pytest.mark.parametrize(
    ("report", "expected_rc", "expected_stdout"),
    [
        (
            DoctorReport(
                local_id="fleet-a",
                generated_at=1000.0,
                status_age_s=None,
                status_warnings=("daemon status snapshot missing",),
                peers=[
                    PeerDiagnosis(
                        peer_id="hub-b",
                        reachable=False,
                        rtt_ms=None,
                        cursor=12,
                        clock_skew_seconds=None,
                        wire_compatibility=WireCompatibility(
                            local_version=2,
                            peer_version=1,
                            effective_version=1,
                            warning="peer speaks legacy wire v1",
                            observed_at=940.0,
                        ),
                        forward_backlog=(
                            ForwardBacklog(
                                peer_hub="hub-c",
                                pending=4,
                                oldest_pending_seconds=125.0,
                            ),
                        ),
                        warnings=("peer hub-b unreachable",),
                    )
                ],
            ),
            1,
            GOLDEN_DOCTOR_NEVER,
        ),
        (
            DoctorReport(
                local_id="fleet-a",
                generated_at=1000.0,
                status_age_s=-15.4,
                status_warnings=("daemon status snapshot is in the future",),
                peers=[
                    PeerDiagnosis(
                        peer_id="hub-b",
                        reachable=True,
                        rtt_ms=12.6,
                        cursor=42,
                        clock_skew_seconds=3.25,
                        wire_compatibility=None,
                        forward_backlog=None,
                        warnings=(),
                    )
                ],
            ),
            1,
            GOLDEN_DOCTOR_FUTURE,
        ),
        (
            DoctorReport(
                local_id="fleet-a",
                generated_at=1000.0,
                status_age_s=37.2,
                status_warnings=(),
                peers=[
                    PeerDiagnosis(
                        peer_id="hub-b",
                        reachable=True,
                        rtt_ms=5.1,
                        cursor=99,
                        clock_skew_seconds=-0.4,
                        wire_compatibility=WireCompatibility(
                            local_version=2,
                            peer_version=2,
                            effective_version=2,
                            warning=None,
                            observed_at=1000.0,
                        ),
                        forward_backlog=None,
                        warnings=(),
                    )
                ],
            ),
            0,
            GOLDEN_DOCTOR_AGO,
        ),
    ],
)
def test_doctor_text_report_golden(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    report: DoctorReport,
    expected_rc: int,
    expected_stdout: str,
) -> None:
    async def _fake_diagnose(**_kwargs: Any) -> DoctorReport:
        return report

    monkeypatch.setattr(doctor_cli, "diagnose", _fake_diagnose)
    rc = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
        ]
    )
    assert rc == expected_rc
    assert capsys.readouterr().out == expected_stdout


def test_federation_list_text_golden(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    states = [
        RotationState(
            domain_id="alpha.example",
            certificate_pins=("sha256:aa", "sha256:bb"),
            signing_key_ids=("k1",),
            expires_at=None,
            days_until_expiry=None,
            revoked=False,
        ),
        RotationState(
            domain_id="beta.example",
            certificate_pins=("sha256:cc",),
            signing_key_ids=(),
            expires_at=2000.0,
            days_until_expiry=12.34,
            revoked=True,
        ),
    ]

    def _fake_load(_store: str, *, now: float) -> list[RotationState]:
        assert now > 0
        return states

    monkeypatch.setattr(federation_cli, "load_rotation_states", _fake_load)
    rc = cli.main(["federation", "list", "--federation-store", str(tmp_path / "store.json")])
    assert rc == 0
    assert capsys.readouterr().out == GOLDEN_FEDERATION_LIST


def test_main_dispatches_every_cli_command(monkeypatch: pytest.MonkeyPatch) -> None:
    dispatched: list[str] = []

    def _make_handler(name: str, code: int) -> Callable[[argparse.Namespace], int]:
        def _handler(_args: argparse.Namespace) -> int:
            dispatched.append(name)
            return code

        return _handler

    routes: list[tuple[str, str, int, list[str]]] = [
        ("config", "run_config_command", 101, ["config", "validate", "fleet.json"]),
        ("forward", "run_forward_command", 102, ["forward", "status", "--state-dir", "/tmp/s"]),
        (
            "doctor",
            "run_doctor_command",
            103,
            ["doctor", "--state-dir", "/tmp/s", "--local-id", "a", "--peer", "b=ws://p:8876"],
        ),
        (
            "federation",
            "run_federation_command",
            104,
            ["federation", "list", "--federation-store", "s"],
        ),
        ("incident", "run_incident_command", 105, ["incident", "timeline", "hub.db"]),
        ("journal", "run_journal_command", 106, ["journal", "verify", "--state-dir", "/tmp/s"]),
        ("health", "run_health_command", 107, ["health", "--state-dir", "/tmp/s"]),
        (
            "spend",
            "run_spend_command",
            109,
            ["spend", "status", "--config", "f.json", "--peer", "p", "--pool", "gpu"],
        ),
        ("pools", "run_pools_command", 110, ["pools", "--state-dir", "/tmp/s"]),
        ("observed", "run_observed_command", 111, ["observed", "--state-dir", "/tmp/s"]),
        ("otel", "run_otel_command", 112, ["otel", "verify", "--receipt", "r.json"]),
        (
            "attachment",
            "run_attachment_command",
            113,
            [
                "attachment",
                "fetch",
                "--config",
                "f.json",
                "--peer",
                "p",
                "--scope",
                "proj",
                "--digest",
                "0" * 64,
            ],
        ),
        ("ops", "run_ops_command", 114, ["ops", "--config", "f.json"]),
    ]

    for route_name, attr_name, code, _argv in routes:
        monkeypatch.setattr(cli, attr_name, _make_handler(route_name, code))

    seen_live_probes: list[object] = []

    def _fake_maintenance(
        _args: argparse.Namespace,
        *,
        live_probe: Callable[[Any], Awaitable[DoctorReport]] | None = None,
    ) -> int:
        dispatched.append("maintenance")
        seen_live_probes.append(live_probe)
        return 108

    monkeypatch.setattr(cli, "run_maintenance_command", _fake_maintenance)

    def _fake_sync_status(_state_dir: str, *, json_output: bool = False) -> int:
        dispatched.append(f"sync_status:{json_output}")
        return 115

    monkeypatch.setattr(cli, "run_sync_status", _fake_sync_status)

    for _route_name, _attr_name, code, argv in routes:
        assert cli.main(argv) == code

    assert (
        cli.main(
            [
                "maintenance",
                "preview",
                "--config",
                "a.json",
                "--replacement-config",
                "b.json",
                "--rollback-state-dir",
                "/tmp/rb",
                "--service-pid",
                "1234",
            ]
        )
        == 108
    )
    assert seen_live_probes == [doctor_cli.probe_configured_peers]

    assert cli.main(["sync", "status", "--state-dir", "/tmp/s"]) == 115

    # sync run route: verify main routes sync run into the sync-run execution path
    def _fail_sync_config(_args: argparse.Namespace) -> Any:
        dispatched.append("sync_run")
        raise ValueError("sentinel sync run stop")

    monkeypatch.setattr(cli, "resolve_sync_config", _fail_sync_config)
    assert cli.main(["sync", "run", "--state-dir", "/tmp/s", "--local-id", "a", "--once"]) == 2

    assert dispatched == [
        "config",
        "forward",
        "doctor",
        "federation",
        "incident",
        "journal",
        "health",
        "spend",
        "pools",
        "observed",
        "otel",
        "attachment",
        "ops",
        "maintenance",
        "sync_status:False",
        "sync_run",
    ]


async def test_peer_transport_selection_per_peer_trust_and_default_port_443(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakePeer:
        certfiles: tuple[str, ...] = ("peer.pem",)

    class _FakeSnapshot:
        certificate_pem: bytes = b"PEM"
        client_certificate_pem: bytes | None = None
        client_key_pem: bytes | None = None
        peer = _FakePeer()

    class _FakeTrust:
        def snapshot_for(self, _peer_id: str) -> _FakeSnapshot:
            return _FakeSnapshot()

    per_peer_trust: Any = _FakeTrust()
    factory = peer_transport_selection.default_fetcher_factory(
        "fleet-a", trust=None, trust_by_peer={"hub-b": per_peer_trust}
    )
    fetcher = factory(PeerLink(peer_id="hub-b", uri="wss://peer.example"))
    assert isinstance(fetcher, LiveTrustFetcher)

    seen_pinned: list[tuple[str, int]] = []
    seen_default: list[tuple[str, int]] = []

    def _fake_pinned_prober(*_args: Any, **_kwargs: Any) -> Callable[[str, int], Awaitable[float]]:
        async def _probe(host: str, port: int) -> float:
            seen_pinned.append((host, port))
            return 123.0

        return _probe

    async def _fake_default_prober(host: str, port: int) -> float:
        seen_default.append((host, port))
        return 999.0

    monkeypatch.setattr(peer_transport_selection, "pinned_tls_prober_from_pem", _fake_pinned_prober)
    monkeypatch.setattr(peer_transport_selection, "default_tls_prober", _fake_default_prober)
    prober = peer_transport_selection.trust_dispatching_prober(
        [PeerLink(peer_id="hub-b", uri="wss://peer.example")],
        {"hub-b": per_peer_trust},
    )
    assert prober is not None
    assert await prober("peer.example", 443) == 123.0
    assert seen_pinned == [("peer.example", 443)]
    assert seen_default == []
