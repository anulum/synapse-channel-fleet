# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — source and mirror receipt construction
"""Exercise the signed receipt builders independently of equality policy."""

from pathlib import Path

import pytest
from synapse_channel.core.merkle import build_root
from synapse_channel.core.receipt_signing import generate_receipt_signing_key

from journal_test_support import event
from synapse_fleet.journal_audit_files import (
    MIRROR_RECEIPT_KIND,
    SOURCE_RECEIPT_KIND,
)
from synapse_fleet.journal_audit_signing import (
    build_signed_mirror_receipt,
    build_signed_source_receipt,
)
from synapse_fleet.journal_public_view import MIRROR_VIEW


def test_signed_receipt_builders_emit_their_exact_schema_kinds(tmp_path: Path) -> None:
    key_path = tmp_path / "receipt.key"
    generate_receipt_signing_key(key_path)

    mirror = build_signed_mirror_receipt(
        peer_id="hub-a",
        root=build_root([]),
        view=MIRROR_VIEW,
        signing_key_path=key_path,
    )
    assert mirror["receipt_kind"] == MIRROR_RECEIPT_KIND

    source = build_signed_source_receipt(
        source_id="hub-a",
        root=build_root([]),
        view=MIRROR_VIEW,
        signing_key_path=key_path,
    )
    assert source["receipt_kind"] == SOURCE_RECEIPT_KIND


def test_signed_receipt_builders_refuse_unsafe_identity_or_key(tmp_path: Path) -> None:
    key_path = tmp_path / "receipt.key"
    generate_receipt_signing_key(key_path)
    root = build_root([event(1)])

    with pytest.raises(ValueError, match="peer_id must match"):
        build_signed_mirror_receipt(
            peer_id="../hub",
            root=root,
            view=MIRROR_VIEW,
            signing_key_path=key_path,
        )
    with pytest.raises(ValueError, match="cannot read receipt-signing key"):
        build_signed_mirror_receipt(
            peer_id="hub-a",
            root=root,
            view=MIRROR_VIEW,
            signing_key_path=tmp_path / "missing.key",
        )
    with pytest.raises(ValueError, match="source_id must match"):
        build_signed_source_receipt(
            source_id="../hub",
            root=root,
            view=MIRROR_VIEW,
            signing_key_path=key_path,
        )
