# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — licence operator documentation contract
"""Keep signed-time enforcement and host clock operations aligned."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LICENCE_GUIDE = ROOT / "docs" / "licence-verification.md"


def test_licence_guide_distinguishes_skew_tolerance_from_grace() -> None:
    text = LICENCE_GUIDE.read_text(encoding="utf-8")
    prose = " ".join(text.split())

    assert "300 seconds" in text
    assert "not an offline grace period" in prose
    assert "do not widen the tolerance" in prose
    assert "move the system clock" in prose


def test_licence_guide_requires_host_time_sync_without_overclaiming_doctor() -> None:
    text = LICENCE_GUIDE.read_text(encoding="utf-8")
    prose = " ".join(text.split())

    assert "timedatectl show --property=NTPSynchronized --value" in text
    assert "expected value is `yes`" in prose
    assert "NTP or an equivalent managed time service" in prose
    assert "does not prove the licence issuer's clock" in prose
