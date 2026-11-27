# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — journal export and retention commands
"""Exercise snapshot observation through the public fleet CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from synapse_channel.core.persistence import EventStore

from synapse_fleet.cli import main

_REFUSAL = "Record observation refused; check the journal, keys, clock and export budgets."


def _journal(path: Path, *stamps: tuple[str, float]) -> Path:
    """Append real events and return the closed database path."""
    store = EventStore(path)
    try:
        for kind, stamp in stamps:
            store.append(kind, {"task_id": "T", "secret": "never-in-metadata"}, ts=stamp)
    finally:
        store.close()
    return path


def test_export_command_prints_the_snapshot_and_hides_the_payload(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """JSON and text from the CLI agree on a real journal and omit its payload."""
    path = _journal(
        tmp_path / "events.db",
        ("claim", 30.0),
        ("finding", -1.0),
        ("chat", 10.0),
    )
    assert main(["journal", "export", str(path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["entry_count"] == 3
    assert payload["purpose_counts"] == {
        "general_record": 1,
        "operation_record": 1,
        "risk_indicator": 1,
    }
    assert "never-in-metadata" not in json.dumps(payload)
    assert main(["journal", "export", str(path)]) == 0
    text = capsys.readouterr().out
    assert "Record-keeping export" in text
    assert "never-in-metadata" not in text
    assert "Time span:" in text


def test_retention_command_observes_without_deleting(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A reached, short, future, and empty window leave the journal bytes in place."""
    path = _journal(tmp_path / "retained.db", ("checkpoint", 1_577_836_800.0))
    before = path.read_bytes()
    assert main(["journal", "retention", str(path), "--as-of", "1600000000", "--json"]) == 0
    reached = json.loads(capsys.readouterr().out)
    assert reached["reaches_floor"] is True
    assert reached["event_count"] == 1
    assert "No data is deleted" in reached["scope_note"]
    assert path.read_bytes() == before

    short = _journal(tmp_path / "short.db", ("claim", 1_700_000_000.0))
    assert main(["journal", "retention", str(short), "--as-of", "1700000100"]) == 0
    assert "window is short" in capsys.readouterr().out

    future = _journal(tmp_path / "future.db", ("claim", 1_800_000_000.0))
    assert main(["journal", "retention", str(future), "--as-of", "1700000000", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["future_events"] is True

    empty = _journal(tmp_path / "empty.db", ("claim", 10.0))
    assert main(["journal", "retention", str(empty), "--through-seq", "0", "--as-of", "20"]) == 0
    assert "selected log is empty" in capsys.readouterr().out


def test_observation_refuses_a_missing_journal_budget_or_clock(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The CLI reports one refusal and does not invent a journal."""
    missing = tmp_path / "absent.db"
    assert main(["journal", "export", str(missing)]) == 2
    error = capsys.readouterr()
    assert error.out == ""
    assert error.err.strip() == _REFUSAL
    assert not missing.exists()

    path = _journal(tmp_path / "bounded.db", ("claim", 1.0), ("claim", 2.0))
    assert main(["journal", "export", str(path), "--max-events", "1"]) == 2
    assert capsys.readouterr().err.strip() == _REFUSAL
    assert main(["journal", "retention", str(path), "--as-of", "nan"]) == 2
    assert capsys.readouterr().err.strip() == _REFUSAL
    assert main(["journal", "export", str(path), "--through-seq", "-1"]) == 2
    assert capsys.readouterr().err.strip() == _REFUSAL


def _write_receipt_keypair(directory: Path, stem: str = "witness") -> tuple[Path, Path]:
    """Generate a real Ed25519 keypair in Core's merkle-keygen format."""
    import hashlib

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_raw = private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    key_id = hashlib.sha256(pub_raw).hexdigest()[:16]
    priv_path = directory / f"{stem}.pem"
    priv_path.write_bytes(pem)
    priv_path.chmod(0o600)
    pub_path = directory / f"{stem}.pub"
    pub_path.write_text(
        json.dumps(
            {
                "version": 1,
                "algorithm": "ed25519",
                "key_id": key_id,
                "public_key": pub_raw.hex(),
            }
        ),
        encoding="utf-8",
    )
    pub_path.chmod(0o600)
    return priv_path, pub_path


def test_export_and_retention_support_framework_flag_and_ed25519_binding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Sign an eu-ai-act export with Ed25519 and verify it offline via CLI and API."""
    from synapse_fleet.record_keeping_signing import (
        read_record_keeping_export_file,
        sign_record_keeping_export,
        validate_framework,
        verify_record_keeping_export,
    )

    assert validate_framework("eu-ai-act") == "eu-ai-act"
    with pytest.raises(ValueError, match="unsupported record-keeping framework"):
        validate_framework("unknown-framework")

    db_path = _journal(
        tmp_path / "signed.db",
        ("claim", 1_700_000_000.0),
        ("finding", 1_700_000_010.0),
    )
    priv_path, pub_path = _write_receipt_keypair(tmp_path, "primary")
    _other_priv, other_pub = _write_receipt_keypair(tmp_path, "other")

    assert (
        main(
            [
                "journal",
                "export",
                str(db_path),
                "--framework",
                "eu-ai-act",
                "--signing-key",
                str(priv_path),
                "--json",
            ]
        )
        == 0
    )
    raw_json = capsys.readouterr().out
    signed_doc = json.loads(raw_json)
    assert signed_doc["framework"] == "eu-ai-act"
    assert "never-in-metadata" not in raw_json
    assert "verification" in signed_doc
    export_file = tmp_path / "export.json"
    export_file.write_text(raw_json, encoding="utf-8")

    # Human signed export prints framework + signed witness line
    assert (
        main(
            [
                "journal",
                "export",
                str(db_path),
                "--framework",
                "eu-ai-act",
                "--signing-key",
                str(priv_path),
            ]
        )
        == 0
    )
    human_out = capsys.readouterr().out
    assert "Framework: eu-ai-act" in human_out
    assert "Signed witness: ed25519 key_id=" in human_out

    # Retention accepts --framework eu-ai-act
    assert (
        main(
            [
                "journal",
                "retention",
                str(db_path),
                "--framework",
                "eu-ai-act",
                "--as-of",
                "1700000100",
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["framework"] == "eu-ai-act"

    # CLI verify-export passes in both text and JSON modes
    assert (
        main(
            [
                "journal",
                "verify-export",
                str(export_file),
                "--verification-key",
                str(pub_path),
                "--json",
            ]
        )
        == 0
    )
    verified = json.loads(capsys.readouterr().out)
    assert verified["verified"] is True
    assert verified["framework"] == "eu-ai-act"
    assert verified["bundle_sha256"] == signed_doc["verification"]["bundle_sha256"]

    assert (
        main(
            [
                "journal",
                "verify-export",
                str(export_file),
                "--verification-key",
                str(pub_path),
            ]
        )
        == 0
    )
    assert "Verified record-keeping export:" in capsys.readouterr().out

    # Untrusted key fails closed
    assert (
        main(
            [
                "journal",
                "verify-export",
                str(export_file),
                "--verification-key",
                str(other_pub),
            ]
        )
        == 2
    )
    assert capsys.readouterr().err.strip() == _REFUSAL

    # Missing signing key fails closed without creating a key
    missing_key = tmp_path / "missing.pem"
    assert (
        main(
            [
                "journal",
                "export",
                str(db_path),
                "--signing-key",
                str(missing_key),
            ]
        )
        == 2
    )
    assert not missing_key.exists()
    assert capsys.readouterr().err.strip() == _REFUSAL

    # Unsupported CLI --framework exits 2 via argparse
    with pytest.raises(SystemExit) as exc_info:
        main(["journal", "export", str(db_path), "--framework", "soc2"])
    assert exc_info.value.code == 2

    # Direct tampering detection on every verification invariant
    with pytest.raises(ValueError, match="already contains"):
        sign_record_keeping_export(signed_doc, signing_key_path=priv_path)
    with pytest.raises(ValueError, match="merkle commitment object"):
        sign_record_keeping_export({"framework": "eu-ai-act"}, signing_key_path=priv_path)

    tampered_framework = dict(signed_doc)
    tampered_framework["framework"] = "tampered"
    with pytest.raises(ValueError, match="SHA-256"):
        verify_record_keeping_export(tampered_framework, verification_key_path=pub_path)

    tampered_merkle = dict(signed_doc)
    tampered_merkle["merkle"] = {"root": "0" * 64}
    with pytest.raises(ValueError, match="merkle commitment"):
        verify_record_keeping_export(tampered_merkle, verification_key_path=pub_path)

    bad_merkle_sig = json.loads(raw_json)
    bad_merkle_sig["verification"]["merkle_signature"]["value"] = "AA" * 44
    with pytest.raises(ValueError, match="merkle signature verification failed"):
        verify_record_keeping_export(bad_merkle_sig, verification_key_path=pub_path)

    no_verification = {k: v for k, v in signed_doc.items() if k != "verification"}
    with pytest.raises(ValueError, match="missing its verification"):
        verify_record_keeping_export(no_verification, verification_key_path=pub_path)

    bad_sig_obj = json.loads(raw_json)
    bad_sig_obj["verification"]["bundle_signature"] = "invalid"
    with pytest.raises(ValueError, match="bundle_signature"):
        verify_record_keeping_export(bad_sig_obj, verification_key_path=pub_path)

    bad_alg = json.loads(raw_json)
    bad_alg["verification"]["bundle_signature"]["algorithm"] = "rsa"
    with pytest.raises(ValueError, match="algorithm"):
        verify_record_keeping_export(bad_alg, verification_key_path=pub_path)

    bad_kid = json.loads(raw_json)
    bad_kid["verification"]["bundle_signature"]["key_id"] = "0000000000000000"
    with pytest.raises(ValueError, match="key_id"):
        verify_record_keeping_export(bad_kid, verification_key_path=pub_path)

    empty_sig = json.loads(raw_json)
    empty_sig["verification"]["bundle_signature"]["value"] = ""
    with pytest.raises(ValueError, match="missing"):
        verify_record_keeping_export(empty_sig, verification_key_path=pub_path)

    bad_b64 = json.loads(raw_json)
    bad_b64["verification"]["bundle_signature"]["value"] = "!!!not-base64!!!"
    with pytest.raises(ValueError, match="base64"):
        verify_record_keeping_export(bad_b64, verification_key_path=pub_path)

    wrong_sig = json.loads(raw_json)
    wrong_sig["verification"]["bundle_signature"]["value"] = "AA" * 44
    with pytest.raises(ValueError, match="Ed25519 signature is invalid"):
        verify_record_keeping_export(wrong_sig, verification_key_path=pub_path)

    # Strict file reader refuses symlinks, duplicate keys, non-finite JSON, and non-objects
    symlink_export = tmp_path / "link.json"
    symlink_export.symlink_to(export_file)
    with pytest.raises(ValueError):
        read_record_keeping_export_file(symlink_export)

    dup_file = tmp_path / "dup.json"
    dup_file.write_text('{"a":1,"a":2}', encoding="utf-8")
    with pytest.raises(ValueError, match="repeats field"):
        read_record_keeping_export_file(dup_file)

    nan_file = tmp_path / "nan.json"
    nan_file.write_text('{"a":NaN}', encoding="utf-8")
    with pytest.raises(ValueError, match="strict JSON"):
        read_record_keeping_export_file(nan_file)

    list_file = tmp_path / "list.json"
    list_file.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object"):
        read_record_keeping_export_file(list_file)
