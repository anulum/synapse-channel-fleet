# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — public receipt envelope verification
"""Refuse corrupted owner-protected receipt envelopes and recover their originals."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from otel_test_support import sample_receipt
from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory
from synapse_fleet.otel_receipt import ReceiptIntegrityError
from synapse_fleet.otel_receipt_io import read_export_receipt, write_export_receipt


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("schema_version", True, "envelope"),
        ("schema_version", 2.0, "envelope"),
        ("schema_version", None, "envelope"),
        ("schema_version", 99, "envelope"),
        ("unexpected", "PRIVATE_VALUE", "envelope"),
        ("attribute_profile", "PRIVATE_PROFILE", "attribute profile"),
        ("hubs", {}, "must be a list"),
        ("hubs", [None], "must be an object"),
        ("hubs", [{}], "row fields"),
        ("generated_at", True, "finite number"),
        ("generated_at", "PRIVATE_TIME", "finite number"),
        ("generated_at", float("nan"), "finite number"),
        ("generated_at", float("inf"), "finite number"),
        ("local_id", None, "non-blank string"),
        ("service_name", " ", "non-blank string"),
        ("span_count", True, "non-negative integer"),
        ("trace_count", 1.5, "non-negative integer"),
        ("skipped_events", -1, "non-negative integer"),
        ("projection_sha256", "a" * 63, "64 lowercase"),
        ("span_identity_sha256", "G" * 64, "64 lowercase"),
        ("receipt_sha256", "0" * 64, "canonical body"),
        ("physical_host_separation_proven", 0, "must remain false"),
        ("collector_visualisation_proven", True, "must remain false"),
        ("collector_base", " http://collector", "base URL is invalid"),
        ("collector_base", "http://collector\n", "base URL is invalid"),
        ("collector_base", "ftp://collector", "base URL is invalid"),
        ("collector_base", "http:///path", "base URL is invalid"),
        ("collector_base", "http://PRIVATE_USER@collector", "base URL is invalid"),
        ("collector_base", "http://user:PRIVATE_PASSWORD@collector", "base URL is invalid"),
        ("collector_base", "http://collector?PRIVATE_QUERY", "base URL is invalid"),
        ("collector_base", "http://collector#PRIVATE_FRAGMENT", "base URL is invalid"),
        ("collector_base", "http://collector/", "not normalised"),
        ("collector_base", "http://collector/v1/traces", "not normalised"),
        ("collector_base", "http://collector/v1/metrics", "not normalised"),
        ("collector_traces_endpoint", "http://collector/PRIVATE_PATH", "does not match"),
    ],
)
def test_public_reader_refuses_corrupt_fields_and_restores_original(
    tmp_path: Path, field: str, value: object, message: str
) -> None:
    """Check typed refusals through protected file reads, then recover valid evidence."""
    root = tmp_path / "envelopes"
    ensure_owner_directory(root, label="owned receipt envelope test")
    receipt = sample_receipt(root / "state")
    target = write_export_receipt(root / "receipt.json", receipt)
    original = target.read_bytes()
    document = receipt.to_dict()
    document[field] = value
    atomic_replace_bytes(target, json.dumps(document).encode("utf-8"), label="corrupt receipt")
    try:
        with pytest.raises(ReceiptIntegrityError, match=message) as refused:
            read_export_receipt(target)
        assert "PRIVATE_" not in str(refused.value)
    finally:
        atomic_replace_bytes(target, original, label="restored receipt envelope")
    assert target.read_bytes() == original and read_export_receipt(target) == receipt


def test_public_reader_requires_every_envelope_field(tmp_path: Path) -> None:
    """Reject a missing required field and restore the accepted original."""
    root = tmp_path / "missing-field"
    ensure_owner_directory(root, label="owned incomplete receipt test")
    receipt = sample_receipt(root / "state")
    target = write_export_receipt(root / "receipt.json", receipt)
    original = target.read_bytes()
    document = receipt.to_dict()
    del document["receipt_sha256"]
    atomic_replace_bytes(target, json.dumps(document).encode("utf-8"), label="incomplete receipt")
    try:
        with pytest.raises(ReceiptIntegrityError, match="envelope"):
            read_export_receipt(target)
    finally:
        atomic_replace_bytes(target, original, label="restored complete receipt")
    assert read_export_receipt(target) == receipt
