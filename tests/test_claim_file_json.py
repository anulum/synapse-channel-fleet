# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — bounded claim file decoding
"""Verify the claim file depth guard preserves valid input."""

import json
from pathlib import Path

import pytest

from synapse_fleet.claim_forward_cli import _load_claim_body
from synapse_fleet.claim_forward_protocol import MAX_FORWARD_JSON_DEPTH


@pytest.mark.parametrize("encoding", ["utf-8-sig", "utf-16", "utf-32"])
def test_claim_file_preserves_quoted_delimiters(tmp_path: Path, encoding: str) -> None:
    """Preserve quoted brackets and escapes in the supported encodings."""
    note = '"[example]" ' + "{[" * MAX_FORWARD_JSON_DEPTH
    path = tmp_path / "claim.json"
    path.write_text(json.dumps({"note": note}), encoding=encoding)

    assert _load_claim_body(path, "t1") == {"note": note, "task_id": "t1"}


def test_claim_file_accepts_empty_container_at_depth_boundary(tmp_path: Path) -> None:
    """An empty container at the last allowed value depth can still decode."""
    body: dict[str, object] = {}
    for _ in range(MAX_FORWARD_JSON_DEPTH):
        body = {"detail": body}
    path = tmp_path / "claim.json"
    path.write_text(json.dumps(body), encoding="utf-8")

    assert _load_claim_body(path, "t1") == {**body, "task_id": "t1"}
