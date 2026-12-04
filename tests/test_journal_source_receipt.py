# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — authenticated source-receipt schema
"""Exercise Fleet-native source envelopes before mirror-state access."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from synapse_channel.core.merkle import build_root
from synapse_channel.core.receipt_signing import generate_receipt_signing_key

from journal_test_support import event
from synapse_fleet.journal_audit_receipt import verify_source_receipt
from synapse_fleet.journal_audit_signing import build_signed_source_receipt
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_public_view import MIRROR_VIEW


def _source_bundle(tmp_path: Path) -> tuple[Path, Path, dict[str, object]]:
    private_key = tmp_path / "source.key"
    generate_receipt_signing_key(private_key)
    document = build_signed_source_receipt(
        source_id="hub-a",
        root=build_root([event(1), event(2)]),
        view=MIRROR_VIEW,
        signing_key_path=private_key,
    )
    receipt = tmp_path / "source.json"
    receipt.write_text(json.dumps(document), encoding="utf-8")
    return receipt, Path(f"{private_key}.pub"), document


def test_fleet_source_envelope_verifies_with_its_current_schema(tmp_path: Path) -> None:
    receipt, public_key, _document = _source_bundle(tmp_path)

    verified = verify_source_receipt(receipt_path=receipt, key_path=public_key)
    assert verified.commitment.tree_size == 2
    assert verified.source_id == "hub-a"
    assert verified.view == MIRROR_VIEW


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("receipt_kind", "foreign", "source receipt kind"),
        ("schema_version", 3, "source receipt schema_version"),
        ("schema_version", True, "source receipt schema_version"),
        ("schema_version", 2.0, "source receipt schema_version"),
        ("source_id", "../hub", "invalid source_id"),
    ],
)
def test_fleet_source_envelope_requires_its_exact_schema(
    tmp_path: Path,
    field: str,
    value: object,
    message: str,
) -> None:
    receipt, public_key, document = _source_bundle(tmp_path)
    document[field] = value
    receipt.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(JournalIntegrityError, match=message):
        verify_source_receipt(receipt_path=receipt, key_path=public_key)
