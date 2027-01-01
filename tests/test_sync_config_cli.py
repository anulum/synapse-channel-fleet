# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — versioned config CLI tests
"""Exercise preferred config, validation, redaction, and legacy conversion."""

from __future__ import annotations

import json
from argparse import Namespace
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, NotRequired, TypedDict, Unpack

import pytest
from synapse_channel.federation_api.models import StoredEvent
from synapse_channel.federation_api.peers import EventFetcher

from licence_test_support import write_licence_material
from synapse_fleet import cli, peer_transport_selection
from synapse_fleet.federation_trust import FederationTrust
from synapse_fleet.fleet_config import FleetConfigError, load_fleet_config
from synapse_fleet.sync_cli_config import _runtime_from_config, resolve_sync_config
from synapse_fleet.sync_cli_scheduling import drain_budget_from_args
from synapse_fleet.sync_daemon import PeerLink
from trust_test_support import make_certificate, make_federation_store, write_trust_file


class _TransportCall(TypedDict):
    uri: str
    local_id: str
    token: str | None
    limit: int | None


class _TrustPaths(TypedDict):
    """Path arguments recorded at the configuration loader boundary."""

    federation_store: str | Path
    trust_config: str | Path
    client_certificate_file: NotRequired[str | Path | None]
    client_key_file: NotRequired[str | Path | None]


def _write_token(path: Path, value: str, mode: int = 0o600) -> None:
    path.write_text(value, encoding="utf-8")
    path.chmod(mode)


def _write_config(
    tmp_path: Path, peers: Sequence[Mapping[str, object]] | None = None
) -> tuple[Path, dict[str, Any]]:
    configured_peers = peers or [
        {
            "id": "hub-b",
            "uri": "ws://peer-b:8876",
            "token_file": str(tmp_path / "hub-b.token"),
            "interval": 2.0,
            "limit": 5,
        }
    ]
    licence = write_licence_material(tmp_path, hub_limit=len(configured_peers) + 1)
    document = {
        "version": 2,
        "local_id": "fleet-a",
        "state_dir": str(tmp_path / "state"),
        "licence_file": str(licence.licence_path),
        "licence_trust_store": str(licence.trust_path),
        "scheduler": {
            "max_concurrency": 2,
            "max_pages": 3,
            "max_events": 20,
            "max_peer_seconds": 1.0,
        },
        "journal": {
            "segment_max_bytes": 4096,
            "segment_max_events": 17,
        },
        "peers": configured_peers,
    }
    path = tmp_path / "fleet.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path, document


@pytest.fixture()
def recording_transport(monkeypatch: pytest.MonkeyPatch) -> list[_TransportCall]:
    built: list[_TransportCall] = []

    def builder(
        uri: str,
        *,
        local_id: str,
        token: str | None = None,
        limit: int | None = None,
        **_kwargs: object,
    ) -> EventFetcher:
        built.append({"uri": uri, "local_id": local_id, "token": token, "limit": limit})

        async def fetch(_after_seq: int) -> list[StoredEvent]:
            return []

        return fetch

    monkeypatch.setattr(peer_transport_selection, "network_fetcher", builder)
    return built


def test_config_validate_and_sync_run_use_only_per_peer_token_files(
    tmp_path: Path, recording_transport: list[_TransportCall], capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "CONFIG-ONLY-SECRET"
    _write_token(tmp_path / "hub-b.token", secret)
    config_path, _document = _write_config(tmp_path)

    assert cli.main(["config", "validate", str(config_path)]) == 0
    validation = capsys.readouterr()
    assert "valid fleet config version 2" in validation.out
    assert secret not in validation.out + validation.err

    assert cli.main(["sync", "run", "--config", str(config_path), "--once"]) == 0
    output = capsys.readouterr()
    assert "deprecated" not in output.err
    assert secret not in output.out + output.err
    assert recording_transport == [
        {
            "uri": "ws://peer-b:8876",
            "local_id": "fleet-a",
            "token": secret,
            "limit": 5,
        }
    ]
    status_text = (tmp_path / "state/status.json").read_text(encoding="utf-8")
    assert secret not in status_text
    status = json.loads(status_text)
    assert status["local_id"] == "fleet-a"
    assert status["peers"][0]["peer_id"] == "hub-b"


@pytest.mark.parametrize("condition", ["missing", "too-open", "unreadable"])
def test_config_validation_refuses_unsafe_token_files_without_secret(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], condition: str
) -> None:
    secret = "VALIDATION-MUST-NOT-LEAK"
    token_path = tmp_path / "hub-b.token"
    if condition != "missing":
        _write_token(token_path, secret, mode=0o644 if condition == "too-open" else 0o000)
    config_path, _document = _write_config(tmp_path)

    assert cli.main(["config", "validate", str(config_path)]) == 2
    diagnostic = capsys.readouterr().err
    assert secret not in diagnostic
    assert "token file for peer 'hub-b'" in diagnostic


def test_config_validation_loads_owner_only_client_identity_without_leaking_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    certificate = make_certificate(tmp_path, "mutual-client")
    private_key = certificate.with_suffix(".key")
    certificate.chmod(0o600)
    private_key.chmod(0o600)
    federation_store = make_federation_store(tmp_path, certificate)
    trust_config = write_trust_file(tmp_path, certificate)
    peers = [
        {
            "id": "hub-b",
            "uri": "wss://hub-b:8876",
            "client_certificate_file": str(certificate),
            "client_key_file": str(private_key),
            "interval": 1.0,
            "limit": 10,
            "trust": {
                "config": str(trust_config),
                "federation_store": str(federation_store),
            },
        }
    ]
    config_path, _document = _write_config(tmp_path, peers)

    assert cli.main(["config", "validate", str(config_path)]) == 0
    output = capsys.readouterr()
    assert "valid fleet config" in output.out
    assert private_key.read_text().splitlines()[1] not in output.out + output.err

    private_key.chmod(0o644)
    assert cli.main(["config", "validate", str(config_path)]) == 2
    diagnostic = capsys.readouterr().err
    assert "0400 or 0600" in diagnostic
    assert "PRIVATE KEY" not in diagnostic


def test_config_diagnostic_never_echoes_an_inline_secret(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "INLINE-SECRET-MUST-NOT-LEAK"
    config_path, document = _write_config(tmp_path)
    document["peers"][0]["token"] = secret
    config_path.write_text(json.dumps(document), encoding="utf-8")

    assert cli.main(["config", "validate", str(config_path)]) == 2
    diagnostic = capsys.readouterr().err
    assert "forbidden inline secret" in diagnostic
    assert secret not in diagnostic


def test_config_and_legacy_flags_cannot_be_mixed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_token(tmp_path / "hub-b.token", "secret")
    config_path, _document = _write_config(tmp_path)

    assert (
        cli.main(
            [
                "sync",
                "run",
                "--config",
                str(config_path),
                "--state-dir",
                str(tmp_path / "other"),
                "--once",
            ]
        )
        == 2
    )
    assert "cannot be combined with legacy flags: --state-dir" in capsys.readouterr().err


def test_legacy_flags_flow_through_one_deprecated_path_with_defaults(
    tmp_path: Path, recording_transport: list[_TransportCall], capsys: pytest.CaptureFixture[str]
) -> None:
    licence = write_licence_material(tmp_path, hub_limit=2)
    assert (
        cli.main(
            [
                "sync",
                "run",
                "--state-dir",
                str(tmp_path / "legacy-state"),
                "--local-id",
                "fleet-a",
                "--peer",
                "hub-b=ws://peer-b:8876",
                "--licence-file",
                str(licence.licence_path),
                "--licence-trust-store",
                str(licence.trust_path),
                "--once",
            ]
        )
        == 0
    )

    output = capsys.readouterr()
    assert "legacy sync flags are deprecated" in output.err
    assert recording_transport[0]["token"] is None  # no inline token path remains
    assert recording_transport[0]["limit"] == 500


def test_legacy_sync_rejects_credentials_directory_before_licence_or_transport(
    tmp_path: Path, recording_transport: list[_TransportCall], capsys: pytest.CaptureFixture[str]
) -> None:
    licence = write_licence_material(tmp_path, hub_limit=2)

    code = cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(tmp_path / "legacy-state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer-b:8876",
            "--credentials-dir",
            "/definitely/missing/credentials",
            "--licence-file",
            str(licence.licence_path),
            "--licence-trust-store",
            str(licence.trust_path),
            "--once",
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert recording_transport == []
    assert captured.out == ""
    assert captured.err == "error: sync run --credentials-dir requires --config\n"


def test_legacy_resolver_rejects_credentials_directory_before_required_fields() -> None:
    with pytest.raises(FleetConfigError, match="sync run --credentials-dir requires --config"):
        resolve_sync_config(
            Namespace(config=None, credentials_dir="/definitely/missing/credentials")
        )


def test_legacy_mode_reports_missing_required_fields(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["sync", "run", "--state-dir", str(tmp_path), "--once"]) == 2
    assert "require --state-dir, --local-id" in capsys.readouterr().err


def test_legacy_mode_cannot_bypass_licence_admission(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        cli.main(
            [
                "sync",
                "run",
                "--state-dir",
                str(tmp_path / "state"),
                "--local-id",
                "fleet-a",
                "--peer",
                "hub-b=ws://peer:8876",
                "--once",
            ]
        )
        == 2
    )
    assert "require --licence-file and --licence-trust-store" in capsys.readouterr().err


def test_legacy_sync_rejects_duplicate_peer_ids_before_licence_or_state(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "state"

    code = cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(state_dir),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://127.0.0.1:9",
            "--peer",
            "hub-b=ws://127.0.0.1:10",
            "--licence-file",
            "/definitely/missing/fleet.licence.json",
            "--licence-trust-store",
            "/definitely/missing/licence-trust.json",
            "--once",
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert captured.err == "error: legacy sync --peer contains duplicate id 'hub-b'\n"
    assert not state_dir.exists()


def test_link_token_wins_over_deprecated_global_factory_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured = []

    def builder(_uri: str, *, token: str | None, **_kwargs: object) -> EventFetcher:
        captured.append(token)

        async def fetch(_after_seq: int) -> list[StoredEvent]:
            return []

        return fetch

    monkeypatch.setattr(peer_transport_selection, "network_fetcher", builder)
    factory = peer_transport_selection.default_fetcher_factory("fleet-a")
    factory(PeerLink(peer_id="hub-b", uri="ws://peer:8876", token="right-per-peer"))

    assert captured == ["right-per-peer"]


def test_systemd_credential_reference_is_validated_via_cli_override(
    tmp_path: Path, recording_transport: list[_TransportCall], capsys: pytest.CaptureFixture[str]
) -> None:
    credential_dir = tmp_path / "credentials"
    credential_dir.mkdir()
    _write_token(credential_dir / "peer_hub-b.token", "credential-secret")
    config_path, document = _write_config(tmp_path)
    source_licence = Path(document["licence_file"])
    runtime_licence = credential_dir / "fleet.licence.json"
    runtime_licence.write_bytes(source_licence.read_bytes())
    runtime_licence.chmod(0o400)
    document["peers"][0]["token_file"] = "credential:peer_hub-b.token"
    document["licence_file"] = "credential:fleet.licence.json"
    config_path.write_text(json.dumps(document), encoding="utf-8")

    assert (
        cli.main(
            [
                "config",
                "validate",
                str(config_path),
                "--credentials-dir",
                str(credential_dir),
            ]
        )
        == 0
    )
    assert "valid fleet config" in capsys.readouterr().out


def test_runtime_shares_identical_trust_pairs_and_allows_an_open_peer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    peers = [
        {
            "id": peer_id,
            "uri": f"wss://{peer_id}:8876",
            "interval": 1.0,
            "limit": 10,
            "trust": {
                "config": str(tmp_path / "trust.json"),
                "federation_store": str(tmp_path / "federation.json"),
            },
        }
        for peer_id in ("hub-b", "hub-c")
    ]
    peers.append(
        {
            "id": "open",
            "uri": "ws://open:8876",
            "interval": 1.0,
            "limit": 10,
        }
    )
    path, _document = _write_config(tmp_path, peers)
    sentinel = FederationTrust(tmp_path / "federation.json", tmp_path / "trust.json")
    calls: list[_TrustPaths] = []

    def load(**kwargs: Unpack[_TrustPaths]) -> FederationTrust:
        calls.append(kwargs)
        return sentinel

    monkeypatch.setattr("synapse_fleet.sync_cli_config.FederationTrust.load", load)
    runtime = _runtime_from_config(load_fleet_config(path), once=True)

    assert calls == [
        {
            "federation_store": tmp_path / "federation.json",
            "trust_config": tmp_path / "trust.json",
            "client_certificate_file": None,
            "client_key_file": None,
        }
    ]
    assert runtime.trust_by_peer == {"hub-b": sentinel, "hub-c": sentinel}
    assert runtime.links[2].token_source is None
    assert runtime.journal_policy.segment_max_bytes == 4096
    assert runtime.journal_policy.segment_max_events == 17
    assert runtime.once is True


def test_runtime_never_shares_a_trust_loader_across_distinct_client_identities(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    peers = []
    for peer_id in ("hub-b", "hub-c"):
        peers.append(
            {
                "id": peer_id,
                "uri": f"wss://{peer_id}:8876",
                "client_certificate_file": str(tmp_path / f"{peer_id}.pem"),
                "client_key_file": str(tmp_path / f"{peer_id}.key"),
                "interval": 1.0,
                "limit": 10,
                "trust": {
                    "config": str(tmp_path / "trust.json"),
                    "federation_store": str(tmp_path / "federation.json"),
                },
            }
        )
    path, _document = _write_config(tmp_path, peers)
    loaded: list[_TrustPaths] = []

    def load(**kwargs: Unpack[_TrustPaths]) -> FederationTrust:
        loaded.append(kwargs)
        return FederationTrust(**kwargs)

    monkeypatch.setattr("synapse_fleet.sync_cli_config.FederationTrust.load", load)
    runtime = _runtime_from_config(load_fleet_config(path), once=True)

    assert len(loaded) == 2
    assert runtime.trust_by_peer["hub-b"] is not runtime.trust_by_peer["hub-c"]
    assert {call.get("client_key_file") for call in loaded} == {
        tmp_path / "hub-b.key",
        tmp_path / "hub-c.key",
    }


@pytest.mark.parametrize(
    ("field", "value", "match"),
    [
        ("limit", True, "--limit must be an integer"),
        ("interval", "not-numeric", "--interval must be a finite number"),
        ("interval", float("inf"), "--interval must be a finite number"),
        ("interval", 10**400, "--interval must be a finite number"),
    ],
)
def test_legacy_converter_defends_against_non_argparse_namespaces(
    tmp_path: Path, field: str, value: object, match: str
) -> None:
    values: dict[str, object] = {
        "config": None,
        "state_dir": str(tmp_path),
        "local_id": "fleet-a",
        "peer": [("hub-b", "ws://peer:8876")],
        "token": None,
        "limit": None,
        "interval": None,
        "federation_store": None,
        "trust_config": None,
        "max_concurrency": None,
        "max_pages": None,
        "max_events": None,
        "max_peer_seconds": None,
        "once": True,
    }
    values[field] = value
    with pytest.raises(FleetConfigError, match=match):
        resolve_sync_config(Namespace(**values))


def test_legacy_drain_budget_helper_applies_defaults_and_explicit_values() -> None:
    defaults = drain_budget_from_args(
        Namespace(max_pages=None, max_events=None, max_peer_seconds=None)
    )
    explicit = drain_budget_from_args(Namespace(max_pages=2, max_events=3, max_peer_seconds=4.0))

    assert (defaults.max_pages, defaults.max_events, defaults.max_seconds) == (16, 5000, 10.0)
    assert (explicit.max_pages, explicit.max_events, explicit.max_seconds) == (2, 3, 4.0)


def test_legacy_runtime_uses_bounded_default_journal_policy(tmp_path: Path) -> None:
    licence = write_licence_material(tmp_path, hub_limit=2)
    runtime = resolve_sync_config(
        Namespace(
            config=None,
            state_dir=str(tmp_path / "state"),
            local_id="fleet-a",
            peer=[("hub-b", "ws://peer:8876")],
            token=None,
            licence_file=str(licence.licence_path),
            licence_trust_store=str(licence.trust_path),
            limit=None,
            interval=None,
            federation_store=None,
            trust_config=None,
            max_concurrency=None,
            max_pages=None,
            max_events=None,
            max_peer_seconds=None,
            once=True,
        )
    )

    assert runtime.journal_policy.segment_max_bytes == 16 * 1024 * 1024
    assert runtime.journal_policy.segment_max_events == 50_000


def test_legacy_runtime_preserves_explicit_limits_and_paired_trust(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    licence = write_licence_material(tmp_path, hub_limit=2)
    sentinel = FederationTrust(tmp_path / "federation.json", tmp_path / "trust.json")
    calls: list[_TrustPaths] = []

    def load(**kwargs: Unpack[_TrustPaths]) -> FederationTrust:
        calls.append(kwargs)
        return sentinel

    monkeypatch.setattr("synapse_fleet.sync_cli_config.FederationTrust.load", load)
    values = {
        "config": None,
        "state_dir": str(tmp_path / "state"),
        "local_id": "fleet-a",
        "peer": [("hub-b", "wss://peer:8876")],
        "token": None,
        "licence_file": str(licence.licence_path),
        "licence_trust_store": str(licence.trust_path),
        "limit": 23,
        "interval": 2,
        "federation_store": str(tmp_path / "federation.json"),
        "trust_config": str(tmp_path / "trust.json"),
        "max_concurrency": 3,
        "max_pages": 4,
        "max_events": 5,
        "max_peer_seconds": 6,
        "once": True,
    }

    runtime = resolve_sync_config(Namespace(**values))

    assert runtime.links[0].batch_limit == 23
    assert runtime.links[0].poll_interval == 2.0
    assert runtime.max_concurrency == 3
    assert runtime.drain_budget.max_pages == 4
    assert runtime.drain_budget.max_events == 5
    assert runtime.drain_budget.max_seconds == 6.0
    assert runtime.trust_by_peer == {"hub-b": sentinel}
    assert calls == [
        {
            "federation_store": str(tmp_path / "federation.json"),
            "trust_config": str(tmp_path / "trust.json"),
        }
    ]

    values["federation_store"] = None
    with pytest.raises(FleetConfigError, match="must be used together"):
        resolve_sync_config(Namespace(**values))
