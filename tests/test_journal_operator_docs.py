# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — journal operator documentation contract
"""Keep state anatomy and strict verification discoverable to operators."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECOVERY = ROOT / "docs" / "journal-recovery.md"


def test_journal_recovery_maps_every_durable_state_layer() -> None:
    text = RECOVERY.read_text(encoding="utf-8")

    assert "```mermaid" in text
    for surface in (
        ".synapse-fleet.writer.lock",
        "status.json",
        "claim-forward-status.json",
        "cursor/&lt;peer&gt;.cursor",
        "journal/&lt;peer&gt;.jsonl",
        "journal/segments/&lt;peer&gt;/",
        "manifest.json",
        "prune-plan-v1.json",
        "checkpoint/observed-v2.json",
    ):
        assert surface in text


def test_journal_recovery_distinguishes_doctor_from_locked_verification() -> None:
    text = RECOVERY.read_text(encoding="utf-8")

    assert "cursor == segmented tail" in text
    assert "journal_ok=false" in text
    assert "synapse-fleet journal verify" in text
    assert "Stop the daemon" in text
    assert "authoritative per-peer anatomy" in text
