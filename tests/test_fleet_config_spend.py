# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the versioned spend section and its pinned revocation keys
"""Version 2 loads with spend disabled; version 3 pins the revocation store and its keys."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from synapse_fleet.fleet_config import (
    FLEET_CONFIG_VERSION,
    SUPPORTED_FLEET_CONFIG_VERSIONS,
    FleetConfig,
    FleetConfigError,
    parse_fleet_config,
)
from synapse_fleet.spend_keys import RevocationKeyError, require_pinned, revocation_keys

_BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _public_key() -> str:
    raw = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    return base64.b64encode(raw).decode("ascii")


KEY = _public_key()
OTHER_KEY = _public_key()


def _document(version: int = 3, **extra: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "version": version,
        "local_id": "fleet-a",
        "state_dir": "state",
        "licence_file": "fleet.licence.json",
        "licence_trust_store": "licence-trust.json",
        "scheduler": {
            "max_concurrency": 1,
            "max_pages": 1,
            "max_events": 10,
            "max_peer_seconds": 1.0,
        },
        "peers": [{"id": "hub-b", "uri": "ws://127.0.0.1:8877", "interval": 1, "limit": 10}],
    }
    document.update(extra)
    return document


def _spend(**overrides: object) -> dict[str, object]:
    spend: dict[str, object] = {
        "revocation_store": "revocations",
        "revocation_keys": {"operator-1": KEY},
    }
    spend.update(overrides)
    return {key: value for key, value in spend.items() if value is not None}


def _parse(tmp_path: Path, document: dict[str, Any]) -> FleetConfig:
    return parse_fleet_config(json.dumps(document).encode(), tmp_path / "fleet.json")


def _other_spelling(key: str) -> str:
    """Return a different base64 spelling of the same 32 bytes (unused low bits set)."""
    last = key[-2]
    return key[:-2] + _BASE64_ALPHABET[_BASE64_ALPHABET.index(last) ^ 1] + "="


def test_the_current_version_is_three_and_version_two_still_loads() -> None:
    """Version 3 is current; version 2 is still a supported version."""
    assert FLEET_CONFIG_VERSION == 3
    assert SUPPORTED_FLEET_CONFIG_VERSIONS == frozenset({2, 3})


def test_a_version_two_config_loads_with_spend_disabled(tmp_path: Path) -> None:
    """A previous-version document without revocation fields loads, and spend is disabled."""
    config = _parse(tmp_path, _document(version=2))
    assert config.version == 2
    assert config.spend is None


def test_a_version_three_config_without_spend_has_spend_disabled(tmp_path: Path) -> None:
    """The spend section is optional; nothing enables spend by default."""
    config = _parse(tmp_path, _document())
    assert config.version == 3
    assert config.spend is None


def test_a_spend_section_pins_its_keys_and_resolves_the_store_beside_the_config(
    tmp_path: Path,
) -> None:
    """A relative store resolves beside the JSON file; an absolute store stays absolute."""
    keys = {"operator-1": KEY, "operator-2": OTHER_KEY}
    config = _parse(tmp_path, _document(spend=_spend(revocation_keys=keys)))
    assert config.spend is not None
    assert config.spend.revocation_store == tmp_path / "revocations"
    assert dict(config.spend.revocation_keys) == keys
    absolute = tmp_path / "elsewhere"
    config = _parse(tmp_path, _document(spend=_spend(revocation_store=str(absolute))))
    assert config.spend is not None and config.spend.revocation_store == absolute


def test_the_pinned_keys_are_read_only(tmp_path: Path) -> None:
    """A loaded config's pinned keys cannot be changed in place."""
    config = _parse(tmp_path, _document(spend=_spend()))
    assert config.spend is not None
    writable = cast("dict[str, str]", config.spend.revocation_keys)
    with pytest.raises(TypeError):
        writable["intruder"] = OTHER_KEY
    assert dict(config.spend.revocation_keys) == {"operator-1": KEY}


def test_a_spend_section_under_version_two_is_refused(tmp_path: Path) -> None:
    """Only the current version may enable spend."""
    with pytest.raises(FleetConfigError, match="spend needs fleet config version 3"):
        _parse(tmp_path, _document(version=2, spend=_spend()))


@pytest.mark.parametrize(
    ("spend", "match"),
    [
        ("revocations", "spend must be an object"),
        (_spend(revocation_keys=None), "spend is missing fields: revocation_keys"),
        (_spend(revocation_store=None), "spend is missing fields: revocation_store"),
        ({**_spend(), "extra": 1}, "spend has unknown fields: extra"),
        ({**_spend(), "token": "x"}, "forbidden inline secret fields: token"),
        (_spend(revocation_store=" "), "spend revocation_store must be a non-empty string"),
        (_spend(revocation_keys={}), "at least one key id"),
        (_spend(revocation_keys=[]), "at least one key id"),
        (_spend(revocation_keys=[{"key_id": "operator-1", "public_key": KEY}]), "at least one"),
        (_spend(revocation_keys={"operator-1": 5}), "must be base64 text"),
        (_spend(revocation_keys={"bad id": KEY}), "key id must match"),
        (_spend(revocation_keys={"": KEY}), "key id must match"),
        (_spend(revocation_keys={"x" * 129: KEY}), "key id must match"),
        (_spend(revocation_keys={"operator-1": "!" + KEY}), "not strict base64"),
        (_spend(revocation_keys={"operator-1": KEY[:20] + "\n" + KEY[20:]}), "strict base64"),
        (_spend(revocation_keys={"operator-1": "é" + KEY}), "not strict base64"),
        (_spend(revocation_keys={"operator-1": base64.b64encode(b"x" * 31).decode()}), "32-byte"),
        (_spend(revocation_keys={"operator-1": KEY.rstrip("=")}), "not strict base64"),
        (_spend(revocation_keys={"operator-1": _other_spelling(KEY)}), "32-byte"),
    ],
    ids=[
        "not-an-object",
        "no-keys",
        "no-store",
        "unknown-field",
        "inline-secret",
        "blank-store",
        "empty-keys",
        "keys-list",
        "core-pool-key-list",
        "non-text-key",
        "spaced-key-id",
        "empty-key-id",
        "long-key-id",
        "stray-marks",
        "embedded-newline",
        "non-ascii",
        "short-key",
        "unpadded",
        "non-canonical",
    ],
)
def test_enabling_spend_without_valid_pinned_keys_is_refused_at_load(
    tmp_path: Path, spend: object, match: str
) -> None:
    """A spend section needs a store and at least one exact, strict base64 Ed25519 key."""
    with pytest.raises(FleetConfigError, match=match):
        _parse(tmp_path, _document(spend=spend))


def test_a_non_canonical_spelling_decodes_to_the_same_key_and_is_still_refused() -> None:
    """Only the canonical spelling counts, so a recorded key compares with a pinned one by text."""
    variant = _other_spelling(KEY)
    assert variant != KEY
    assert base64.b64decode(variant, validate=True) == base64.b64decode(KEY)
    with pytest.raises(RevocationKeyError, match="32-byte"):
        revocation_keys({"operator-1": variant})


def test_recorded_keys_count_only_when_each_is_exactly_pinned() -> None:
    """A recorded key must be a pinned key id with the pinned key; anything else is refused."""
    pinned = revocation_keys({"operator-1": KEY, "operator-2": OTHER_KEY})
    require_pinned({"operator-1": KEY}, pinned)
    require_pinned({"operator-1": KEY, "operator-2": OTHER_KEY}, pinned)
    with pytest.raises(RevocationKeyError, match="'operator-3' is not a pinned key"):
        require_pinned({"operator-3": KEY}, pinned)
    with pytest.raises(RevocationKeyError, match="'operator-1' is not a pinned key"):
        require_pinned({"operator-1": OTHER_KEY}, pinned)
    with pytest.raises(RevocationKeyError, match="at least one key id"):
        require_pinned([], pinned)
    with pytest.raises(RevocationKeyError, match="base64 text"):
        require_pinned({"operator-1": 7}, pinned)
