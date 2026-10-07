# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — registered signed owner-revocation workflow
"""Persist and re-read genuine signed operator revocations through the installed CLI."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from synapse_channel.core.spend_epoch import sign_owner_revocation

from cli_offline_runtime_support import document, output, prepare_root
from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory
from synapse_fleet.spend_revocations import RevocationStore


def test_registered_spend_revocation_round_trip_preserves_signed_epoch(tmp_path: Path) -> None:
    """Add, list and deduplicate one actual signature without activating spend authority."""
    runtime = prepare_root(tmp_path / "spend-revocations")
    try:
        store = runtime.root / "revocations"
        ensure_owner_directory(store, label="owned revocation store")
        private = Ed25519PrivateKey.generate()
        keys = {
            "owned-operator": base64.b64encode(private.public_key().public_bytes_raw()).decode()
        }
        body: dict[str, object] = {
            "pool_id": "owned-test-pool",
            "revoked_epoch": 1,
            "new_epoch": 2,
            "new_owner_hub_id": "owned-successor",
            "ledger_sequence": 1,
            "ledger_digest": "a" * 64,
            "attestation": "old_key_revoked",
            "cause": "owned offline operator workflow",
            "issued_at": "2026-10-01T00:00:00Z",
        }
        signed = sign_owner_revocation(body, private, "owned-operator")
        key_path = runtime.root / "keys.json"
        signed_path = runtime.root / "revocation.json"
        atomic_replace_bytes(key_path, json.dumps(keys).encode(), label="owned public keys")
        atomic_replace_bytes(
            signed_path, json.dumps(signed).encode(), label="owned signed revocation"
        )
        listing = ["spend", "revocation", "list", "--dir", str(store)]
        assert output(runtime.invoke(listing, 0)) == ""
        adding = [
            "spend",
            "revocation",
            "add",
            "--dir",
            str(store),
            "--keys",
            str(key_path),
            "--file",
            str(signed_path),
        ]
        assert document(runtime.invoke(adding, 0)) == body
        records = list(store.glob("*.json"))
        assert len(records) == 1
        original = records[0].read_bytes()
        assert document(runtime.invoke(listing, 0)) == body
        assert document(runtime.invoke(adding, 0)) == body
        assert list(store.glob("*.json")) == records and records[0].read_bytes() == original
        verified = RevocationStore(store).load()
        assert len(verified) == 1 and verified[0].body() == body
        assert document(runtime.invoke(listing, 0)) == body
        assert len(runtime.calls) == 5
    finally:
        runtime.close()
