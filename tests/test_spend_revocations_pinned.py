# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — owner revocations verify only under the keys the config pins
"""A revocation record never vouches for its own key; every malformed record fails closed."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from synapse_channel.core.spend_epoch import sign_owner_revocation

from runtime_type_support import raises_for_invalid_argument
from spend_owner_support import OPERATOR_KEY, OPERATOR_KEYS, write_json
from synapse_fleet.spend_revocations import RevocationStore, RevocationStoreError

FORGER_KEY = Ed25519PrivateKey.generate()
FORGER_KEYS = {
    "forger-1": base64.b64encode(FORGER_KEY.public_key().public_bytes_raw()).decode("ascii")
}
BODY: dict[str, object] = {
    "pool_id": "pool-a",
    "revoked_epoch": 1,
    "new_epoch": 2,
    "new_owner_hub_id": "owner-hub-2",
    "ledger_sequence": 1,
    "ledger_digest": "a" * 64,
    "attestation": "host_retired",
    "cause": "owner host lost",
    "issued_at": "2026-10-01T00:00:00Z",
}


def _store(tmp_path: Path, keys: Any = OPERATOR_KEYS) -> RevocationStore:
    directory = tmp_path / "revocations"
    directory.mkdir(mode=0o700, exist_ok=True)
    return RevocationStore(directory, keys=keys)


def _signed(
    signer: Ed25519PrivateKey = OPERATOR_KEY, name: str = "operator-1"
) -> dict[str, object]:
    return sign_owner_revocation(BODY, signer, name)


def test_a_store_needs_valid_pinned_keys(tmp_path: Path) -> None:
    """No pinned keys, or malformed ones, refuse the store before any record is read."""
    for keys, match in (
        ({}, "at least one key id"),
        ([], "at least one key id"),
        ({"operator-1": 5}, "base64 text"),
        ({"operator-1": "!" + OPERATOR_KEYS["operator-1"]}, "strict base64"),
    ):
        untyped = not isinstance(keys, dict) or any(
            not isinstance(value, str) for value in keys.values()
        )
        with raises_for_invalid_argument(
            RevocationStoreError, match=f"pinned .*{match}", untyped=untyped
        ):
            _store(tmp_path, keys)


def test_a_record_names_only_the_pinned_key_that_signed_it(tmp_path: Path) -> None:
    """``add`` verifies under the pinned keys and records the signer's pinned key alone."""
    pinned = {**OPERATOR_KEYS, **FORGER_KEYS}
    store = _store(tmp_path, pinned)
    revocation = store.add(_signed())
    assert revocation.key_id == "operator-1"
    [record] = [json.loads(path.read_text()) for path in store.directory.glob("*.json")]
    assert record["keys"] == OPERATOR_KEYS
    assert [item.body() for item in store.load()] == [BODY]


def test_a_revocation_under_an_unpinned_key_is_not_added(tmp_path: Path) -> None:
    """A revocation signed by any key the config does not pin is refused and not written."""
    store = _store(tmp_path)
    with pytest.raises(RevocationStoreError, match="does not trust"):
        store.add(_signed(FORGER_KEY, "forger-1"))
    with pytest.raises(RevocationStoreError, match="does not verify"):
        store.add(_signed(FORGER_KEY, "operator-1"))  # a pinned id, the wrong key
    assert list(store.directory.glob("*.json")) == []


def test_a_record_written_before_pinning_still_loads_when_its_keys_are_pinned(
    tmp_path: Path,
) -> None:
    """A record of the previous format names the keys given at add time; pinned ones load."""
    store = _store(tmp_path)
    write_json(store.directory / "earlier.json", {"keys": OPERATOR_KEYS, "document": _signed()})
    assert [item.body() for item in store.load()] == [BODY]


@pytest.mark.parametrize(
    ("record", "match"),
    [
        ({"keys": [], "document": None}, "refused: revocation keys must map"),
        ({"keys": {}, "document": None}, "refused: revocation keys must map"),
        ({"keys": {"operator-1": 5}, "document": None}, "refused: revocation key 'operator-1'"),
        (
            {"keys": {"operator-1": "%%" + OPERATOR_KEYS["operator-1"]}, "document": None},
            "refused: revocation key 'operator-1' is not strict base64",
        ),
        (
            {"keys": FORGER_KEYS, "document": "forged"},
            "refused: revocation key 'forger-1' is not a pinned key",
        ),
        (
            {"keys": {"operator-1": FORGER_KEYS["forger-1"]}, "document": "forged"},
            "refused: revocation key 'operator-1' is not a pinned key",
        ),
        (
            {"keys": {**OPERATOR_KEYS, **FORGER_KEYS}, "document": "forged"},
            "refused: revocation key 'forger-1' is not a pinned key",
        ),
        ({"keys": OPERATOR_KEYS}, "must hold exactly keys and document"),
        ({"keys": OPERATOR_KEYS, "document": None, "note": 1}, "must hold exactly"),
        (["keys", "document"], "must hold exactly keys and document"),
    ],
    ids=[
        "keys-list",
        "keys-empty",
        "keys-not-text",
        "keys-bad-base64",
        "self-attested",
        "pinned-id-other-key",
        "pinned-plus-self-attested",
        "no-document",
        "extra-field",
        "not-an-object",
    ],
)
def test_a_malformed_or_self_attested_record_fails_the_whole_load(
    tmp_path: Path, record: Any, match: str
) -> None:
    """Every bad record refuses the read with the store's typed error, never another error."""
    store = _store(tmp_path)
    store.add(_signed())
    if isinstance(record, dict) and record.get("document") == "forged":
        record = {**record, "document": _signed(FORGER_KEY, next(iter(record["keys"])))}
    write_json(store.directory / "bad.json", record)
    with pytest.raises(RevocationStoreError, match=f"bad.json .*{match}"):
        store.load()


def test_a_record_naming_pinned_keys_but_signed_by_another_key_does_not_verify(
    tmp_path: Path,
) -> None:
    """The document is verified under the pinned keys, never under the keys a record lists."""
    store = _store(tmp_path)
    write_json(
        store.directory / "swapped.json",
        {"keys": OPERATOR_KEYS, "document": _signed(FORGER_KEY, "operator-1")},
    )
    with pytest.raises(RevocationStoreError, match="swapped.json is invalid: .*does not verify"):
        store.load()


def test_an_unreadable_record_is_refused_with_the_store_error(tmp_path: Path) -> None:
    """Bytes that are not JSON, or not UTF-8, refuse the read cleanly."""
    store = _store(tmp_path)
    for name, raw in (("text.json", b"not json"), ("binary.json", b"\xff\xfe")):
        path = store.directory / name
        path.write_bytes(raw)
        path.chmod(0o600)
        with pytest.raises(RevocationStoreError, match=f"{name} is unreadable"):
            store.load()
        path.unlink()
    path = store.directory / "shared.json"
    write_json(path, {"keys": OPERATOR_KEYS, "document": _signed()})
    path.chmod(0o644)
    with pytest.raises(RevocationStoreError, match="shared.json is unreadable"):
        store.load()
