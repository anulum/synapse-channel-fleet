# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the operator CLI
"""Persistent public federation administration regressions."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from cli_legacy_support import (
    _fed_store,
)
from synapse_fleet import cli


def test_federation_list_human_and_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Expose identical stored pins and keys in both listing formats."""
    store = _fed_store(tmp_path)
    assert cli.main(["federation", "list", "--federation-store", str(store)]) == 0
    assert "hub-b: pins=1 keys=1" in capsys.readouterr().out

    assert cli.main(["federation", "list", "--federation-store", str(store), "--json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed[0]["domain_id"] == "hub-b"
    assert parsed[0]["certificate_pins"] == ["sha256:old"]


def test_federation_list_shows_expiry_days(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Include the remaining lifetime of a stored federation grant."""
    from synapse_channel.core.federation import FederationPeer, ScopeGrant
    from synapse_channel.core.federation_store import (
        FederationRecord,
        PeerProvenance,
        save_store,
    )

    record = FederationRecord(
        peer=FederationPeer(
            domain_id="hub-b",
            namespaces=frozenset({"PROJ"}),
            certificate_pins=frozenset({"sha256:old"}),
            signing_key_ids=frozenset({"k-old"}),
            scope_grants=(ScopeGrant(verb="read", namespace="PROJ"),),
            expires_at=time.time() + 20 * 86400.0,
        ),
        provenance=PeerProvenance(source="op", imported_at=1.0, confirmed_by="ops"),
    )
    store = tmp_path / "fed.json"
    save_store(store, [record])
    assert cli.main(["federation", "list", "--federation-store", str(store)]) == 0
    out = capsys.readouterr().out
    assert "expiry=19" in out or "expiry=20" in out


def test_federation_add_and_remove_pin_by_value(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Persist pin rotation through the public mutation commands."""
    store = _fed_store(tmp_path)
    assert (
        cli.main(
            [
                "federation",
                "add-pin",
                "--federation-store",
                str(store),
                "--domain",
                "hub-b",
                "--pin",
                "sha256:new",
            ]
        )
        == 0
    )
    assert "pins=2" in capsys.readouterr().out
    assert (
        cli.main(
            [
                "federation",
                "remove-pin",
                "--federation-store",
                str(store),
                "--domain",
                "hub-b",
                "--pin",
                "sha256:old",
            ]
        )
        == 0
    )
    assert "pins=1" in capsys.readouterr().out


def test_federation_add_pin_from_certfile(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Derive and persist the actual generated certificate fingerprint."""
    import subprocess  # nosec B404

    from synapse_channel.core.tls import certificate_sha256_pin

    store = _fed_store(tmp_path)
    cert = tmp_path / "peer.pem"
    key = tmp_path / "peer.key"
    subprocess.run(  # nosec B603 B607
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=hub-b",
        ],
        check=True,
        capture_output=True,
    )
    assert (
        cli.main(
            [
                "federation",
                "add-pin",
                "--federation-store",
                str(store),
                "--domain",
                "hub-b",
                "--certfile",
                str(cert),
            ]
        )
        == 0
    )
    from synapse_channel.core.federation_store import load_store

    assert certificate_sha256_pin(cert) in load_store(store)["hub-b"].peer.certificate_pins


def test_federation_remove_last_pin_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Retain the final certificate pin when removal would weaken trust."""
    store = _fed_store(tmp_path)
    code = cli.main(
        [
            "federation",
            "remove-pin",
            "--federation-store",
            str(store),
            "--domain",
            "hub-b",
            "--pin",
            "sha256:old",
        ]
    )
    assert code == 1
    assert "last certificate pin" in capsys.readouterr().err


def test_federation_key_rotation(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Persist signing-key addition and removal through public commands."""
    store = _fed_store(tmp_path)
    assert (
        cli.main(
            [
                "federation",
                "add-key",
                "--federation-store",
                str(store),
                "--domain",
                "hub-b",
                "--key-id",
                "k-new",
            ]
        )
        == 0
    )
    assert "keys=2" in capsys.readouterr().out
    assert (
        cli.main(
            [
                "federation",
                "remove-key",
                "--federation-store",
                str(store),
                "--domain",
                "hub-b",
                "--key-id",
                "k-old",
            ]
        )
        == 0
    )
    assert "keys=1" in capsys.readouterr().out


def test_federation_revoke_and_reinstate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Persist and render both grant revocation and reinstatement."""
    store = _fed_store(tmp_path)
    assert (
        cli.main(["federation", "revoke", "--federation-store", str(store), "--domain", "hub-b"])
        == 0
    )
    assert "REVOKED" in capsys.readouterr().out
    assert (
        cli.main(["federation", "reinstate", "--federation-store", str(store), "--domain", "hub-b"])
        == 0
    )
    assert "REVOKED" not in capsys.readouterr().out


def test_federation_absent_domain_exits_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Refuse a mutation naming an absent federation domain."""
    store = _fed_store(tmp_path)
    code = cli.main(["federation", "revoke", "--federation-store", str(store), "--domain", "hub-z"])
    assert code == 1
    assert "no peering for domain" in capsys.readouterr().err
