# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — migrated public documentation naming guard
"""Keep retired campaign labels out of migrated public documentation."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MIGRATED_PUBLIC_DOCUMENTS = ("CHANGELOG.md", "deploy/README.md")
RETIRED_PUBLIC_CAMPAIGN_LABEL = re.compile(r"\b(?:C[234]|D6|[A-Z]-phase|Phase \d+\+\d+)\b")
REVIEW_FINDING_TAG = re.compile(r"\((?:F|N|P|R)\d+\)")


@pytest.mark.parametrize("relative_path", MIGRATED_PUBLIC_DOCUMENTS)
def test_public_documents_use_descriptive_campaign_names(relative_path: str) -> None:
    """Read the migrated documents and reject their retired planning token forms."""
    text = (ROOT / relative_path).read_text(encoding="utf-8")
    forbidden = sorted(set(RETIRED_PUBLIC_CAMPAIGN_LABEL.findall(text)))
    assert forbidden == [], f"{relative_path} uses retired campaign labels: {forbidden}"


def test_shipped_source_carries_no_review_finding_tags() -> None:
    """Reject internal review-finding tags such as ``(R3)`` anywhere in the shipped source."""
    tagged = [
        f"{path.relative_to(ROOT)}:{number}"
        for path in sorted((ROOT / "src").rglob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if REVIEW_FINDING_TAG.search(line)
    ]
    assert tagged == [], f"source lines carry review-finding tags: {tagged}"
