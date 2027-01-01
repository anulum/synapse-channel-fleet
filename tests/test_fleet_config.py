# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict runtime-configuration tests
"""Prove schema exactness, per-peer values, and secret-free diagnostics."""

import json

import pytest

from synapse_fleet.fleet_config import (
    FleetConfigError,
    HealthProbeConfig,
    IdentityKeyConfig,
    load_fleet_config,
    parse_fleet_config,
)
from synapse_fleet.journal_policy import (
    DEFAULT_SEGMENT_MAX_BYTES,
    DEFAULT_SEGMENT_MAX_EVENTS,
)


def _document():
    return {
        "version": 2,
        "local_id": "fleet-a",
        "state_dir": "state",
        "licence_file": "fleet.licence.json",
        "licence_trust_store": "licence-trust.json",
        "scheduler": {
            "max_concurrency": 2,
            "max_pages": 4,
            "max_events": 100,
            "max_peer_seconds": 1.5,
        },
        "peers": [
            {
                "id": "hub-b",
                "uri": "wss://hub-b.example:8876",
                "token_file": "tokens/hub-b.token",
                "client_certificate_file": "credentials/hub-b-client.pem",
                "client_key_file": "credentials/hub-b-client.key",
                "interval": 2.5,
                "limit": 250,
                "trust": {
                    "config": "trust.json",
                    "federation_store": "federation.json",
                },
            },
            {
                "id": "hub-c",
                "uri": "ws://127.0.0.1:8877",
                "interval": 7,
                "limit": 500,
            },
        ],
    }


def _parse(tmp_path, document=None, *, credentials_directory=None):
    path = tmp_path / "fleet.json"
    raw = json.dumps(document or _document()).encode()
    return parse_fleet_config(raw, path, credentials_directory=credentials_directory)


def test_valid_config_preserves_distinct_peer_settings_and_relative_paths(tmp_path):
    config = _parse(tmp_path)

    assert config.local_id == "fleet-a"
    assert config.state_dir == tmp_path / "state"
    assert config.licence_file == tmp_path / "fleet.licence.json"
    assert config.licence_trust_store == tmp_path / "licence-trust.json"
    assert config.scheduler.max_concurrency == 2
    assert config.scheduler.max_pages == 4
    assert config.scheduler.max_events == 100
    assert config.scheduler.max_peer_seconds == 1.5
    assert config.journal.segment_max_bytes == DEFAULT_SEGMENT_MAX_BYTES
    assert config.journal.segment_max_events == DEFAULT_SEGMENT_MAX_EVENTS
    first, second = config.peers
    assert first.peer_id == "hub-b"
    assert first.token_file == tmp_path / "tokens/hub-b.token"
    assert first.client_certificate_file == tmp_path / "credentials/hub-b-client.pem"
    assert first.client_key_file == tmp_path / "credentials/hub-b-client.key"
    assert first.interval == 2.5
    assert first.limit == 250
    assert first.trust_config == tmp_path / "trust.json"
    assert first.federation_store == tmp_path / "federation.json"
    assert second.token_file is None
    assert second.client_certificate_file is second.client_key_file is None
    assert second.trust_config is second.federation_store is None


def test_absolute_paths_are_not_rebased(tmp_path):
    document = _document()
    document["state_dir"] = str(tmp_path / "absolute-state")
    document["peers"][0]["token_file"] = str(tmp_path / "token")
    document["peers"][0]["client_certificate_file"] = str(tmp_path / "client.pem")
    document["peers"][0]["client_key_file"] = str(tmp_path / "client.key")
    document["licence_file"] = str(tmp_path / "fleet.licence.json")

    config = _parse(tmp_path, document)

    assert config.state_dir == tmp_path / "absolute-state"
    assert config.peers[0].token_file == tmp_path / "token"
    assert config.peers[0].client_certificate_file == tmp_path / "client.pem"
    assert config.peers[0].client_key_file == tmp_path / "client.key"


def test_systemd_credential_reference_uses_explicit_or_environment_directory(tmp_path, monkeypatch):
    document = _document()
    document["peers"][0]["token_file"] = "credential:peer_hub-b.token"
    document["peers"][0]["client_certificate_file"] = "credential:peer_hub-b.pem"
    document["peers"][0]["client_key_file"] = "credential:peer_hub-b.key"
    document["licence_file"] = "credential:fleet.licence.json"

    explicit = _parse(tmp_path, document, credentials_directory=tmp_path / "explicit")
    assert explicit.peers[0].token_file == tmp_path / "explicit/peer_hub-b.token"
    assert explicit.peers[0].client_certificate_file == tmp_path / "explicit/peer_hub-b.pem"
    assert explicit.peers[0].client_key_file == tmp_path / "explicit/peer_hub-b.key"
    assert explicit.licence_file == tmp_path / "explicit/fleet.licence.json"

    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "environment"))
    inherited = _parse(tmp_path, document)
    assert inherited.peers[0].token_file == tmp_path / "environment/peer_hub-b.token"
    assert inherited.peers[0].client_certificate_file == tmp_path / "environment/peer_hub-b.pem"
    assert inherited.peers[0].client_key_file == tmp_path / "environment/peer_hub-b.key"
    assert inherited.licence_file == tmp_path / "environment/fleet.licence.json"


def test_systemd_credential_reference_requires_a_safe_runtime_directory(tmp_path, monkeypatch):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    document = _document()
    document["peers"][0]["token_file"] = "credential:peer_hub-b.token"
    with pytest.raises(FleetConfigError, match="CREDENTIALS_DIRECTORY"):
        _parse(tmp_path, document)

    document["peers"][0]["token_file"] = "credential:../escape"
    with pytest.raises(FleetConfigError, match="one filename"):
        _parse(tmp_path, document, credentials_directory=tmp_path)

    document["peers"][0]["token_file"] = "credential:.."
    with pytest.raises(FleetConfigError, match="one filename"):
        _parse(tmp_path, document, credentials_directory=tmp_path)


def test_client_identity_files_are_paired_and_require_pinned_trust(tmp_path):
    for missing in ("client_certificate_file", "client_key_file"):
        document = _document()
        document["peers"][0].pop(missing)
        with pytest.raises(FleetConfigError, match="must be used together"):
            _parse(tmp_path, document)

    document = _document()
    document["peers"][0].pop("trust")
    with pytest.raises(FleetConfigError, match="requires pinned trust"):
        _parse(tmp_path, document)


@pytest.mark.parametrize("field", ["token", "secret", "password", "bearer"])
def test_inline_secret_fields_are_rejected_without_rendering_the_value(tmp_path, field):
    secret = "NEVER-PRINT-THIS-CREDENTIAL"
    document = _document()
    document["peers"][0][field] = secret

    with pytest.raises(FleetConfigError) as failure:
        _parse(tmp_path, document)

    assert "forbidden inline secret" in str(failure.value)
    assert secret not in str(failure.value)


def test_duplicate_peer_ids_and_json_fields_are_rejected(tmp_path):
    document = _document()
    document["peers"][1]["id"] = "hub-b"
    with pytest.raises(FleetConfigError, match="duplicate peer ids: hub-b"):
        _parse(tmp_path, document)

    raw = b'{"version":1,"version":1}'
    with pytest.raises(FleetConfigError, match="duplicate field 'version'"):
        parse_fleet_config(raw, tmp_path / "fleet.json")


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda document: document.update(extra=True), "unknown fields: extra"),
        (lambda document: document.pop("state_dir"), "missing fields: state_dir"),
        (lambda document: document.pop("licence_file"), "missing fields: licence_file"),
        (lambda document: document.update(version=1), "unsupported fleet config version"),
        (lambda document: document.update(version=4), "unsupported fleet config version"),
        (lambda document: document.update(version=True), "unsupported fleet config version"),
        (lambda document: document.update(local_id=" "), "local_id"),
        (lambda document: document.update(scheduler=[]), "scheduler must be an object"),
        (lambda document: document.update(peers=[]), "non-empty list"),
        (lambda document: document.update(peers={}), "non-empty list"),
    ],
)
def test_top_level_schema_is_exact(tmp_path, mutate, match):
    document = _document()
    mutate(document)
    with pytest.raises(FleetConfigError, match=match):
        _parse(tmp_path, document)


@pytest.mark.parametrize(
    ("field", "value", "match"),
    [
        ("max_concurrency", 0, "positive integer"),
        ("max_concurrency", True, "positive integer"),
        ("max_pages", 1.5, "positive integer"),
        ("max_events", 0, "positive integer"),
        ("max_peer_seconds", float("nan"), "positive finite"),
        ("max_peer_seconds", float("inf"), "positive finite"),
        ("max_peer_seconds", True, "positive finite"),
        ("max_peer_seconds", 10**400, "positive finite"),
    ],
)
def test_scheduler_numbers_do_not_coerce_or_admit_nonfinite_values(tmp_path, field, value, match):
    document = _document()
    document["scheduler"][field] = value
    with pytest.raises(FleetConfigError, match=match):
        _parse(tmp_path, document)


def test_scheduler_unknown_and_missing_fields_are_rejected(tmp_path):
    document = _document()
    document["scheduler"]["extra"] = 1
    with pytest.raises(FleetConfigError, match="unknown fields: extra"):
        _parse(tmp_path, document)

    document = _document()
    document["scheduler"].pop("max_pages")
    with pytest.raises(FleetConfigError, match="missing fields: max_pages"):
        _parse(tmp_path, document)


def test_explicit_journal_rotation_limits_are_strict_and_preserved(tmp_path):
    document = _document()
    document["journal"] = {
        "segment_max_bytes": 4096,
        "segment_max_events": 17,
    }

    config = _parse(tmp_path, document)

    assert config.journal.segment_max_bytes == 4096
    assert config.journal.segment_max_events == 17


@pytest.mark.parametrize(
    ("journal", "match"),
    [
        ([], "journal must be an object"),
        ({"segment_max_bytes": 1}, "missing fields: segment_max_events"),
        (
            {"segment_max_bytes": 1, "segment_max_events": 1, "extra": 1},
            "unknown fields: extra",
        ),
        ({"segment_max_bytes": 0, "segment_max_events": 1}, "positive integer"),
        ({"segment_max_bytes": 64 * 1024**2 + 1, "segment_max_events": 1}, "must not exceed"),
        ({"segment_max_bytes": 1, "segment_max_events": True}, "positive integer"),
    ],
)
def test_journal_rotation_schema_rejects_unbounded_or_coerced_values(tmp_path, journal, match):
    document = _document()
    document["journal"] = journal
    with pytest.raises(FleetConfigError, match=match):
        _parse(tmp_path, document)


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda peer: peer.update(extra=1), "unknown fields: extra"),
        (lambda peer: peer.pop("uri"), "missing fields: uri"),
        (lambda peer: peer.update(id=""), "id must be a non-empty string"),
        (lambda peer: peer.update(id="../escape"), "id must match"),
        (lambda peer: peer.update(id="x" * 129), "id must match"),
        (lambda peer: peer.update(uri="https://peer"), "ws:// or wss://"),
        (lambda peer: peer.update(uri="ws://[broken"), "uri is malformed"),
        (lambda peer: peer.update(uri="ws://peer:99999"), "uri is malformed"),
        (lambda peer: peer.update(uri="ws://secret@peer"), "without userinfo"),
        (lambda peer: peer.update(uri="ws://peer?token=secret"), "without userinfo"),
        (lambda peer: peer.update(interval=0), "positive finite"),
        (lambda peer: peer.update(interval=float("nan")), "positive finite"),
        (lambda peer: peer.update(limit=True), "positive integer"),
        (lambda peer: peer.update(limit=10_001), "must not exceed 10000"),
        (lambda peer: peer.update(token_file=""), "token_file"),
        (lambda peer: peer.update(trust=[]), "trust must be an object"),
    ],
)
def test_peer_schema_is_exact(tmp_path, mutate, match):
    document = _document()
    mutate(document["peers"][0])
    with pytest.raises(FleetConfigError, match=match):
        _parse(tmp_path, document)


def test_peer_entry_and_trust_fields_are_exact(tmp_path):
    document = _document()
    document["peers"][0] = []
    with pytest.raises(FleetConfigError, match="peer entry 0 must be an object"):
        _parse(tmp_path, document)

    document = _document()
    document["peers"][0]["trust"]["extra"] = "x"
    with pytest.raises(FleetConfigError, match="unknown fields: extra"):
        _parse(tmp_path, document)

    document = _document()
    document["peers"][0]["trust"].pop("config")
    with pytest.raises(FleetConfigError, match="missing fields: config"):
        _parse(tmp_path, document)


@pytest.mark.parametrize("raw", [b"[]", b"{", b"\xff"])
def test_invalid_json_and_root_types_fail_without_raw_content(tmp_path, raw):
    with pytest.raises(FleetConfigError):
        parse_fleet_config(raw, tmp_path / "fleet.json")


def test_load_reports_missing_file_without_echoing_path_contents(tmp_path):
    with pytest.raises(FleetConfigError, match="fleet config is unavailable"):
        load_fleet_config(tmp_path / "missing.json")

    path = tmp_path / "fleet.json"
    path.write_text(json.dumps(_document()), encoding="utf-8")
    loaded = load_fleet_config(path, credentials_directory=str(tmp_path / "credentials"))
    assert loaded.path == path


def test_load_refuses_symlink_and_directory_config_paths(tmp_path):
    """The final config path must be a regular non-symlink file."""
    real = tmp_path / "fleet.json"
    real.write_text(json.dumps(_document()), encoding="utf-8")
    link = tmp_path / "fleet.link.json"
    link.symlink_to(real)
    with pytest.raises(FleetConfigError, match="unavailable"):
        load_fleet_config(link)

    directory = tmp_path / "config-dir"
    directory.mkdir(mode=0o700)
    with pytest.raises(FleetConfigError, match="regular file"):
        load_fleet_config(directory)


def test_a_health_probe_is_optional_and_resolves_its_token_file(tmp_path):
    document = _document()
    document["peers"][0]["health"] = {"token_file": "tokens/hub-b.metrics"}
    document["peers"][1]["health"] = {}
    first, second = _parse(tmp_path, document).peers
    assert first.health == HealthProbeConfig(token_file=tmp_path / "tokens/hub-b.metrics")
    assert second.health == HealthProbeConfig(token_file=None)
    assert _parse(tmp_path).peers[0].health is None

    runtime = tmp_path / "credentials"
    document["peers"][0]["health"] = {"token_file": "credential:peer_hub-b.metrics"}
    configured = _parse(tmp_path, document, credentials_directory=runtime)
    assert configured.peers[0].health == HealthProbeConfig(
        token_file=runtime / "peer_hub-b.metrics"
    )


@pytest.mark.parametrize(
    ("health", "match"),
    [
        ([], "peer 'hub-b' health must be an object"),
        ({"token_file": ""}, "peer 'hub-b' health token_file must be a non-empty string"),
        ({"url": "https://hub-b"}, "peer 'hub-b' health has unknown fields: url"),
        ({"token": "s3cret"}, "peer 'hub-b' health contains forbidden inline secret fields"),
    ],
)
def test_a_health_probe_schema_is_exact_and_secret_free(tmp_path, health, match):
    document = _document()
    document["peers"][0]["health"] = health
    with pytest.raises(FleetConfigError, match=match) as refused:
        _parse(tmp_path, document)
    assert "s3cret" not in str(refused.value)


def test_an_identity_key_is_optional_and_resolves_like_a_credential(tmp_path):
    assert _parse(tmp_path).identity is None
    document = _document()
    document["identity"] = {"key_file": "keys/fleet-a.pem", "key_id": " fleet-a-key "}
    assert _parse(tmp_path, document).identity == IdentityKeyConfig(
        key_file=tmp_path / "keys/fleet-a.pem", key_id="fleet-a-key"
    )

    runtime = tmp_path / "credentials"
    document["identity"]["key_file"] = "credential:fleet-a.pem"
    configured = _parse(tmp_path, document, credentials_directory=runtime)
    assert configured.identity is not None
    assert configured.identity.key_file == runtime / "fleet-a.pem"


@pytest.mark.parametrize(
    ("identity", "match"),
    [
        ("keys/fleet-a.pem", "identity must be an object"),
        ({"key_file": "keys/fleet-a.pem"}, "identity is missing fields: key_id"),
        ({"key_id": "fleet-a-key"}, "identity is missing fields: key_file"),
        ({"key_file": "k.pem", "key_id": "  "}, "identity key_id must be a non-empty string"),
        ({"key_file": "", "key_id": "k"}, "identity key_file must be a non-empty string"),
        (
            {"key_file": "k.pem", "key_id": "k", "sender": "fleet-a"},
            "identity has unknown fields: sender",
        ),
        (
            {"key_file": "k.pem", "key_id": "k", "secret": "s3cret"},
            "identity contains forbidden inline secret fields: secret",
        ),
    ],
)
def test_the_identity_schema_is_exact_and_secret_free(tmp_path, identity, match):
    document = _document()
    document["identity"] = identity
    with pytest.raises(FleetConfigError, match=match) as refused:
        _parse(tmp_path, document)
    assert "s3cret" not in str(refused.value)
