# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — offline verification of independently signed audit commitments
"""Exercise signed source/mirror equality through the public Fleet surface."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from synapse_channel.core.merkle import MerkleRoot, build_root, root_to_json
from synapse_channel.core.receipt_signing import (
    generate_receipt_signing_key,
    load_receipt_signing_key,
    sign_merkle_commitment,
)

from journal_test_support import event
from synapse_fleet import cli
from synapse_fleet.journal_audit_files import SOURCE_RECEIPT_KIND
from synapse_fleet.journal_audit_receipt import (
    AuditEquality,
    verify_audit_equality,
)
from synapse_fleet.journal_audit_signing import build_signed_mirror_receipt
from synapse_fleet.journal_codec import JournalIntegrityError


def _write_json(path: Path, document: object) -> None:
    path.write_text(json.dumps(document, sort_keys=True) + "\n", encoding="utf-8")


def _source_receipt(root: MerkleRoot, key_path: Path) -> dict[str, object]:
    merkle = root_to_json(root)
    return {
        "task_id": "CROSS-HUB-AUDIT-EQUALITY",
        "owner": "hub-a",
        "verification": {
            "merkle": merkle,
            "merkle_signature": sign_merkle_commitment(
                merkle,
                key=load_receipt_signing_key(key_path),
            ),
        },
    }


def _valid_bundle(
    tmp_path: Path,
) -> tuple[Path, Path, Path, Path, dict[str, object], dict[str, object]]:
    events = [event(1), event(2)]
    source_key = tmp_path / "source.key"
    mirror_key = tmp_path / "mirror.key"
    generate_receipt_signing_key(source_key)
    generate_receipt_signing_key(mirror_key)
    source_document = _source_receipt(build_root(events), source_key)
    mirror_document = build_signed_mirror_receipt(
        peer_id="hub-a",
        root=build_root(events, through_seq=2),
        signing_key_path=mirror_key,
    )
    source_receipt = tmp_path / "source.json"
    mirror_receipt = tmp_path / "mirror.json"
    _write_json(source_receipt, source_document)
    _write_json(mirror_receipt, mirror_document)
    return (
        source_receipt,
        mirror_receipt,
        Path(f"{source_key}.pub"),
        Path(f"{mirror_key}.pub"),
        source_document,
        mirror_document,
    )


def _cli_args(
    source_receipt: Path,
    mirror_receipt: Path,
    source_key: Path,
    mirror_key: Path,
) -> list[str]:
    return [
        "journal",
        "audit-equality",
        "--source-receipt",
        str(source_receipt),
        "--mirror-receipt",
        str(mirror_receipt),
        "--source-key",
        str(source_key),
        "--mirror-key",
        str(mirror_key),
    ]


def test_distinct_signed_commitments_verify_offline_in_json_and_text(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source, mirror, source_key, mirror_key, _source_doc, _mirror_doc = _valid_bundle(tmp_path)

    equality = verify_audit_equality(
        source_receipt_path=source,
        mirror_receipt_path=mirror,
        source_key_path=source_key,
        mirror_key_path=mirror_key,
    )
    assert isinstance(equality, AuditEquality)
    assert equality.tree_size == 2
    assert equality.first_seq == 1
    assert equality.last_seq == 2
    assert equality.source_through_seq == 0
    assert equality.mirror_through_seq == 2
    assert equality.source_key_id != equality.mirror_key_id

    assert cli.main([*_cli_args(source, mirror, source_key, mirror_key), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload == equality.to_dict()
    assert payload["status"] == "verified"
    assert payload["mirror"]["peer_id"] == "hub-a"

    assert cli.main(_cli_args(source, mirror, source_key, mirror_key)) == 0
    assert capsys.readouterr().out.strip() == equality.render()


def test_equality_requires_distinct_deployment_keys(tmp_path: Path) -> None:
    source, mirror, source_key, _mirror_key, _source_doc, mirror_doc = _valid_bundle(tmp_path)
    source_private = tmp_path / "source.key"
    mirror_doc = build_signed_mirror_receipt(
        peer_id="hub-a",
        root=build_root([event(1), event(2)], through_seq=2),
        signing_key_path=source_private,
    )
    _write_json(mirror, mirror_doc)

    with pytest.raises(JournalIntegrityError, match="distinct deployment signing keys"):
        verify_audit_equality(
            source_receipt_path=source,
            mirror_receipt_path=mirror,
            source_key_path=source_key,
            mirror_key_path=source_key,
        )


@pytest.mark.parametrize("receipt_label", ["source", "mirror"])
def test_unsigned_or_tampered_receipts_fail_closed(
    tmp_path: Path,
    receipt_label: str,
) -> None:
    source, mirror, source_key, mirror_key, source_doc, mirror_doc = _valid_bundle(tmp_path)
    document = source_doc if receipt_label == "source" else mirror_doc
    target = source if receipt_label == "source" else mirror
    altered = copy.deepcopy(document)
    verification = altered["verification"]
    assert isinstance(verification, dict)
    verification.pop("merkle_signature")
    _write_json(target, altered)

    with pytest.raises(
        JournalIntegrityError,
        match=rf"{receipt_label} receipt signature refused: receipt carries no",
    ):
        verify_audit_equality(
            source_receipt_path=source,
            mirror_receipt_path=mirror,
            source_key_path=source_key,
            mirror_key_path=mirror_key,
        )


def test_tampered_commitment_and_swapped_trust_roots_are_refused(tmp_path: Path) -> None:
    source, mirror, source_key, mirror_key, _source_doc, mirror_doc = _valid_bundle(tmp_path)

    with pytest.raises(JournalIntegrityError, match="source receipt signature refused.*untrusted"):
        verify_audit_equality(
            source_receipt_path=source,
            mirror_receipt_path=mirror,
            source_key_path=mirror_key,
            mirror_key_path=source_key,
        )

    altered = copy.deepcopy(mirror_doc)
    verification = altered["verification"]
    assert isinstance(verification, dict)
    merkle = verification["merkle"]
    assert isinstance(merkle, dict)
    merkle["root"] = "0" * 64
    _write_json(mirror, altered)
    with pytest.raises(JournalIntegrityError, match="mirror receipt signature refused"):
        verify_audit_equality(
            source_receipt_path=source,
            mirror_receipt_path=mirror,
            source_key_path=source_key,
            mirror_key_path=mirror_key,
        )


def test_independently_signed_different_logs_never_form_equality(tmp_path: Path) -> None:
    source, mirror, source_key, mirror_key, _source_doc, _mirror_doc = _valid_bundle(tmp_path)
    different = build_signed_mirror_receipt(
        peer_id="hub-a",
        root=build_root([event(1)]),
        signing_key_path=tmp_path / "mirror.key",
    )
    _write_json(mirror, different)

    with pytest.raises(
        JournalIntegrityError,
        match="source and mirror commit different log states",
    ):
        verify_audit_equality(
            source_receipt_path=source,
            mirror_receipt_path=mirror,
            source_key_path=source_key,
            mirror_key_path=mirror_key,
        )


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("receipt_kind", "foreign", "mirror receipt kind"),
        ("schema_version", 2, "mirror receipt schema_version"),
        ("peer_id", "../hub", "invalid peer_id"),
        ("peer_id", 4, "invalid peer_id"),
    ],
)
def test_mirror_context_is_strict(
    tmp_path: Path,
    field: str,
    value: object,
    message: str,
) -> None:
    source, mirror, source_key, mirror_key, _source_doc, mirror_doc = _valid_bundle(tmp_path)
    mirror_doc[field] = value
    _write_json(mirror, mirror_doc)

    with pytest.raises(JournalIntegrityError, match=message):
        verify_audit_equality(
            source_receipt_path=source,
            mirror_receipt_path=mirror,
            source_key_path=source_key,
            mirror_key_path=mirror_key,
        )


def test_fleet_source_and_mirror_context_labels_must_agree(tmp_path: Path) -> None:
    source, mirror, source_key, mirror_key, source_doc, _mirror_doc = _valid_bundle(tmp_path)
    source_doc.update(
        receipt_kind=SOURCE_RECEIPT_KIND,
        schema_version=1,
        source_id="hub-a",
    )
    _write_json(source, source_doc)
    mirror_doc = build_signed_mirror_receipt(
        peer_id="hub-b",
        root=build_root([event(1), event(2)], through_seq=2),
        signing_key_path=tmp_path / "mirror.key",
    )
    _write_json(mirror, mirror_doc)

    with pytest.raises(JournalIntegrityError, match="source_id and mirror receipt peer_id"):
        verify_audit_equality(
            source_receipt_path=source,
            mirror_receipt_path=mirror,
            source_key_path=source_key,
            mirror_key_path=mirror_key,
        )


def test_cli_converts_key_parse_failures_to_a_bounded_error(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source, mirror, _source_key, mirror_key, _source_doc, _mirror_doc = _valid_bundle(tmp_path)
    invalid_key = tmp_path / "invalid.pub"
    _write_json(invalid_key, {})

    assert cli.main(_cli_args(source, mirror, invalid_key, mirror_key)) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "unsupported verification-key algorithm" in captured.err
