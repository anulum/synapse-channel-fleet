# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict operator trust-config tests
"""Refuse schema drift and coercion in versioned operator trust config."""

import json

import pytest

from synapse_fleet.federation_trust import FederationTrust, FleetTrustError
from trust_test_support import (
    KEY_ID,
    make_certificate,
    make_federation_store,
    write_trust_file,
)


@pytest.fixture()
def certfile(tmp_path):
    return make_certificate(tmp_path)


@pytest.fixture()
def federation_store(tmp_path, certfile):
    return make_federation_store(tmp_path, certfile)


def test_trust_config_must_be_readable_json_object(tmp_path, federation_store):
    with pytest.raises(FleetTrustError, match="trust config unreadable"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=tmp_path / "missing.json",
        )

    bad = tmp_path / "trust.json"
    bad.write_text("{not json")
    with pytest.raises(FleetTrustError, match="not valid JSON"):
        FederationTrust.load(federation_store=federation_store, trust_config=bad)

    bad.write_text("[]")
    with pytest.raises(FleetTrustError, match="must be a JSON object"):
        FederationTrust.load(federation_store=federation_store, trust_config=bad)


def test_trust_config_refuses_symlink_final_path(tmp_path, federation_store):
    """FLEET-H-NEW-09: trust config and material must not be final symlinks."""
    from pathlib import Path

    from synapse_fleet.trust_config import read_trust_bytes

    real = tmp_path / "trust.json"
    real.write_text("{}", encoding="utf-8")
    link = tmp_path / "trust.link.json"
    link.symlink_to(real)
    with pytest.raises(FleetTrustError, match="unreadable"):
        read_trust_bytes(link, "trust config")

    directory = tmp_path / "trust-dir"
    directory.mkdir(mode=0o700)
    with pytest.raises(FleetTrustError, match="unreadable|regular file"):
        read_trust_bytes(Path(directory), "trust config")

    with pytest.raises(FleetTrustError, match="unreadable"):
        FederationTrust.load(federation_store=federation_store, trust_config=link)


@pytest.mark.parametrize("version", [None, True, "1", 2])
def test_trust_config_requires_exact_supported_version(
    tmp_path, certfile, federation_store, version
):
    trust_config = write_trust_file(tmp_path, certfile)
    document = json.loads(trust_config.read_text())
    if version is None:
        document.pop("version")
    else:
        document["version"] = version
    trust_config.write_text(json.dumps(document))

    with pytest.raises(FleetTrustError, match="unsupported trust config version"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=trust_config,
        )


@pytest.mark.parametrize(
    "field,value,reason",
    [
        ("domain_id", 7, "domain_id must be a non-empty string"),
        ("namespace", "", "namespace must be a non-empty string"),
        ("signing_key_ids", "key-b", "must be a non-empty string list"),
        ("signing_key_ids", [], "must be a non-empty string list"),
        ("certfiles", [False], "must be a non-empty string"),
        ("revoked", "false", "revoked must be a boolean"),
    ],
)
def test_trust_config_rejects_coerced_peer_fields(
    tmp_path, certfile, federation_store, field, value, reason
):
    trust_config = write_trust_file(tmp_path, certfile)
    document = json.loads(trust_config.read_text())
    document["peers"]["hub-b"][field] = value
    trust_config.write_text(json.dumps(document))

    with pytest.raises(FleetTrustError, match=reason):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=trust_config,
        )


def test_trust_config_rejects_unknown_top_level_and_peer_fields(
    tmp_path, certfile, federation_store
):
    trust_config = write_trust_file(tmp_path, certfile)
    document = json.loads(trust_config.read_text())
    document["unexpected"] = True
    trust_config.write_text(json.dumps(document))
    with pytest.raises(FleetTrustError, match="unknown fields: unexpected"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=trust_config,
        )

    document.pop("unexpected")
    document["peers"]["hub-b"]["unexpected"] = True
    trust_config.write_text(json.dumps(document))
    with pytest.raises(FleetTrustError, match="unknown fields: unexpected"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=trust_config,
        )


def test_trust_config_rejects_blank_ids_empty_peers_and_non_object_entries(
    tmp_path, certfile, federation_store
):
    trust_config = write_trust_file(tmp_path, certfile)
    document = json.loads(trust_config.read_text())
    entry = document["peers"].pop("hub-b")
    document["peers"][" "] = entry
    trust_config.write_text(json.dumps(document))
    with pytest.raises(FleetTrustError, match="peer id must be a non-empty string"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=trust_config,
        )

    trust_config.write_text('{"version": 1, "peers": {}}')
    with pytest.raises(FleetTrustError, match="non-empty 'peers'"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=trust_config,
        )

    trust_config.write_text('{"version": 1, "peers": {"hub-b": "not-an-object"}}')
    with pytest.raises(FleetTrustError, match="must be an object"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=trust_config,
        )


def test_trust_config_requires_every_peer_field(tmp_path, certfile, federation_store):
    with pytest.raises(FleetTrustError, match="missing fields: signing_key_ids"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=write_trust_file(
                tmp_path,
                certfile,
                drop="signing_key_ids",
            ),
        )


def test_trust_config_stably_deduplicates_rotation_material(tmp_path, certfile, federation_store):
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=write_trust_file(
            tmp_path,
            certfile,
            signing_key_ids=[KEY_ID, KEY_ID],
            certfiles=[certfile, certfile],
        ),
    )

    snapshot = trust.snapshot_for("hub-b")
    assert snapshot.peer.signing_key_ids == (KEY_ID,)
    assert snapshot.peer.certfiles == (str(certfile),)
