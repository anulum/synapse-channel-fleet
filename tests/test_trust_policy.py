# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict federation policy and certificate tests
"""Refuse federation-store drift and validate real certificate encodings."""

import builtins
import json
import subprocess  # nosec B404

import pytest

from synapse_fleet.federation_trust import FederationTrust, FleetTrustError
from trust_test_support import (
    NOW,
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


def test_federation_store_must_be_readable_json_with_record_objects(tmp_path, certfile):
    trust_config = write_trust_file(tmp_path, certfile)
    missing = tmp_path / "missing-federation.json"
    with pytest.raises(FleetTrustError, match="federation store unreadable"):
        FederationTrust.load(federation_store=missing, trust_config=trust_config)

    bad_store = tmp_path / "federation.json"
    bad_store.write_text("{not json")
    with pytest.raises(FleetTrustError, match="federation store is not valid JSON"):
        FederationTrust.load(federation_store=bad_store, trust_config=trust_config)

    bad_store.write_text('{"version": 1, "records": {}}')
    with pytest.raises(FleetTrustError, match="must contain a records list"):
        FederationTrust.load(federation_store=bad_store, trust_config=trust_config)

    bad_store.write_text('{"version": 1, "records": [false]}')
    with pytest.raises(FleetTrustError, match="record must be an object"):
        FederationTrust.load(federation_store=bad_store, trust_config=trust_config)


@pytest.mark.parametrize("version", [None, True, "1", 2])
def test_federation_store_requires_exact_supported_version(
    tmp_path, certfile, federation_store, version
):
    document = json.loads(federation_store.read_text())
    if version is None:
        document.pop("version")
    else:
        document["version"] = version
    federation_store.write_text(json.dumps(document))

    with pytest.raises(FleetTrustError, match="unsupported federation store version"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=write_trust_file(tmp_path, certfile),
        )


def test_federation_store_rejects_unknown_shape_and_duplicate_domains(
    tmp_path, certfile, federation_store
):
    document = json.loads(federation_store.read_text())
    document["unexpected"] = True
    federation_store.write_text(json.dumps(document))
    with pytest.raises(FleetTrustError, match="unknown fields: unexpected"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=write_trust_file(tmp_path, certfile),
        )

    document.pop("unexpected")
    document["records"].append(document["records"][0])
    federation_store.write_text(json.dumps(document))
    with pytest.raises(FleetTrustError, match="duplicate federation domain_id"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=write_trust_file(tmp_path, certfile),
        )


@pytest.mark.parametrize(
    "field,value,reason",
    [
        ("domain_id", 7, "domain_id must be a non-empty string"),
        ("namespaces", "PROJ", "must be a string list"),
        ("certificate_pins", [False], "must be a string list"),
        ("signing_key_ids", None, "must be a string list"),
        ("scope_grants", "read", "must be a list"),
        ("expires_at", True, "expires_at must be a number"),
        ("expires_at", "1", "expires_at must be a number"),
        ("expires_at", float("inf"), "expires_at must be finite"),
        ("expires_at", 10**400, "expires_at must be finite"),
        ("revoked", "false", "revoked must be a boolean"),
        ("provenance", "operator", "provenance must be an object"),
    ],
)
def test_federation_store_rejects_coerced_record_fields(
    tmp_path, certfile, federation_store, field, value, reason
):
    document = json.loads(federation_store.read_text())
    document["records"][0][field] = value
    federation_store.write_text(json.dumps(document))

    with pytest.raises(FleetTrustError, match=reason):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=write_trust_file(tmp_path, certfile),
        )


def test_federation_store_rejects_record_grant_and_provenance_schema_drift(
    tmp_path, certfile, federation_store
):
    document = json.loads(federation_store.read_text())
    record = document["records"][0]
    record["unexpected"] = True
    federation_store.write_text(json.dumps(document))
    with pytest.raises(FleetTrustError, match="record has unknown fields"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=write_trust_file(tmp_path, certfile),
        )

    record.pop("unexpected")
    record["scope_grants"] = [{"verb": "read", "namespace": "PROJ", "extra": True}]
    federation_store.write_text(json.dumps(document))
    with pytest.raises(FleetTrustError, match="scope grant must contain only"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=write_trust_file(tmp_path, certfile),
        )

    record["scope_grants"] = [{"verb": "", "namespace": "PROJ"}]
    federation_store.write_text(json.dumps(document))
    with pytest.raises(FleetTrustError, match="scope grant verb must be a non-empty string"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=write_trust_file(tmp_path, certfile),
        )

    record["scope_grants"] = [{"verb": "read", "namespace": "PROJ"}]
    record["provenance"]["unexpected"] = True
    federation_store.write_text(json.dumps(document))
    with pytest.raises(FleetTrustError, match="provenance has unknown fields"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=write_trust_file(tmp_path, certfile),
        )

    record["provenance"].pop("unexpected")
    record["provenance"]["source"] = 7
    federation_store.write_text(json.dumps(document))
    with pytest.raises(FleetTrustError, match="provenance source must be a string"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=write_trust_file(tmp_path, certfile),
        )

    record["provenance"]["source"] = "test"
    record["provenance"]["imported_at"] = "1"
    federation_store.write_text(json.dumps(document))
    with pytest.raises(FleetTrustError, match="provenance imported_at must be a number"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=write_trust_file(tmp_path, certfile),
        )

    record["provenance"]["imported_at"] = float("inf")
    federation_store.write_text(json.dumps(document))
    with pytest.raises(FleetTrustError, match="provenance imported_at must be finite"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=write_trust_file(tmp_path, certfile),
        )


def test_real_der_certificate_is_normalised_and_invalid_material_is_refused(
    tmp_path, certfile, federation_store
):
    der = tmp_path / "peer.der"
    subprocess.run(  # nosec B603 B607 -- fixed test-only command
        [
            "openssl",
            "x509",
            "-in",
            str(certfile),
            "-outform",
            "DER",
            "-out",
            str(der),
        ],
        check=True,
        capture_output=True,
    )
    der_trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=write_trust_file(tmp_path, der),
    )
    assert der_trust.authoriser_for("hub-b", lambda: NOW)().allowed is True

    invalid = tmp_path / "invalid.pem"
    invalid.write_bytes(b"not a certificate")
    invalid_trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=write_trust_file(tmp_path, invalid),
    )
    with pytest.raises(FleetTrustError, match="certificate unusable"):
        invalid_trust.snapshot_for("hub-b")


def test_missing_cryptography_support_is_reported(
    tmp_path, certfile, federation_store, monkeypatch
):
    real_import = builtins.__import__

    def deny_cryptography(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "cryptography" or name.startswith("cryptography."):
            raise ModuleNotFoundError("No module named 'cryptography'")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", deny_cryptography)
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=write_trust_file(tmp_path, certfile),
    )

    with pytest.raises(FleetTrustError, match=r"synapse-channel-fleet\[mtls\]"):
        trust.authoriser_for("hub-b", lambda: NOW)
