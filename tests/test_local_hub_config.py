# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the strict local_hub configuration section
"""The ``local_hub`` section is optional, exact, secret-free and resolves files like credentials."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from synapse_fleet.fleet_config import (
    FleetConfig,
    FleetConfigError,
    IdentityKeyConfig,
    LocalHubConfig,
    parse_fleet_config,
)


def _document(local_hub: object = None) -> dict[str, Any]:
    document: dict[str, Any] = {
        "version": 2,
        "local_id": "fleet-a",
        "state_dir": "state",
        "licence_file": "fleet.licence.json",
        "licence_trust_store": "licence-trust.json",
        "scheduler": {
            "max_concurrency": 1,
            "max_pages": 1,
            "max_events": 1,
            "max_peer_seconds": 1.0,
        },
        "peers": [{"id": "hub-b", "uri": "ws://127.0.0.1:8877", "interval": 1, "limit": 1}],
    }
    if local_hub is not None:
        document["local_hub"] = local_hub
    return document


def _parse(
    tmp_path: Path, local_hub: object = None, *, credentials: Path | None = None
) -> FleetConfig:
    raw = json.dumps(_document(local_hub)).encode()
    return parse_fleet_config(raw, tmp_path / "fleet.json", credentials_directory=credentials)


def test_the_section_is_optional(tmp_path: Path) -> None:
    assert _parse(tmp_path).local_hub is None


def test_every_field_resolves_and_the_identity_follows_the_scope(tmp_path: Path) -> None:
    runtime = tmp_path / "credentials"
    config = _parse(
        tmp_path,
        {
            "uri": "wss://hub.example:8876",
            "agent": "fleet-import",
            "message_auth_key_file": "keys/local.hmac",
            "token_file": "credential:local.token",
            "identity": {"key_file": "credential:local.pem", "key_id": " local-key "},
        },
        credentials=runtime,
    )
    assert config.local_hub == LocalHubConfig(
        uri="wss://hub.example:8876",
        agent="fleet-import",
        message_auth_key_file=tmp_path / "keys/local.hmac",
        token_file=runtime / "local.token",
        identity=IdentityKeyConfig(key_file=runtime / "local.pem", key_id="local-key"),
    )
    assert config.local_hub.identity_for("PROJECT") == "PROJECT/fleet-import"
    minimal = _parse(
        tmp_path, {"uri": "ws://127.0.0.1:8876", "agent": "a", "message_auth_key_file": "k"}
    ).local_hub
    assert minimal is not None
    assert (minimal.token_file, minimal.identity) == (None, None)


_VALID = {"uri": "ws://127.0.0.1:8876", "agent": "fleet-import", "message_auth_key_file": "k"}


@pytest.mark.parametrize(
    ("change", "match"),
    [
        ("not an object", "local_hub must be an object"),
        ({"uri": "ws://127.0.0.1:1", "agent": "a"}, "missing fields: message_auth_key_file"),
        ({"uri": "ws://127.0.0.1:1", "message_auth_key_file": "k"}, "missing fields: agent"),
        ({**_VALID, "secret": "s3cret"}, "forbidden inline secret fields: secret"),
        ({**_VALID, "sender": "P/x"}, "local_hub has unknown fields: sender"),
        ({**_VALID, "agent": "P/fleet"}, "local_hub agent must match"),
        ({**_VALID, "agent": "x" * 65}, "local_hub agent must match"),
        ({**_VALID, "agent": "  "}, "local_hub agent must be a non-empty string"),
        ({**_VALID, "uri": "http://127.0.0.1:1"}, "local_hub uri must be absolute ws://"),
        ({**_VALID, "uri": "ws://u:p@127.0.0.1:1"}, "local_hub uri must be absolute ws://"),
        ({**_VALID, "uri": "ws://[broken"}, "local_hub uri is malformed"),
        ({**_VALID, "uri": "ws://hub.example:8876"}, "must use wss:// outside loopback"),
        ({**_VALID, "uri": "ws://10.0.0.5:8876"}, "must use wss:// outside loopback"),
        ({**_VALID, "message_auth_key_file": ""}, "message_auth_key_file must be a non-empty"),
        ({**_VALID, "token_file": "credential:"}, "token_file credential reference"),
        ({**_VALID, "identity": "k.pem"}, "local_hub identity must be an object"),
        ({**_VALID, "identity": {"key_file": "k.pem"}}, "local_hub identity is missing fields"),
    ],
)
def test_the_section_is_exact_and_never_echoes_a_secret(
    tmp_path: Path, change: object, match: str
) -> None:
    with pytest.raises(FleetConfigError, match=match) as refused:
        _parse(tmp_path, change, credentials=tmp_path)
    assert "s3cret" not in str(refused.value)


@pytest.mark.parametrize(
    "uri",
    ["ws://localhost:8876", "ws://127.5.0.1:8876", "ws://[::1]:8876", "wss://hub.example:8876"],
)
def test_plaintext_is_kept_for_loopback_and_tls_for_every_other_host(
    tmp_path: Path, uri: str
) -> None:
    config = _parse(tmp_path, {**_VALID, "uri": uri}, credentials=tmp_path)
    assert config.local_hub is not None and config.local_hub.uri == uri
