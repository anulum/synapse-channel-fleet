# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — kernel receipt failure and same-target recovery
"""Qualify public receipt cleanup under actual Linux and Windows storage refusal."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path

from receipt_pressure_support import linux_pressure, qualify_pressure
from receipt_volume_support import bounded_ntfs_volume


def test_public_receipt_recovers_from_real_kernel_storage_pressure(tmp_path: Path) -> None:
    """Leave no partial evidence after OS refusal, then publish on the same target."""
    if os.name == "nt":
        volume_root = Path(os.environ.get("FLEET_PRESSURE_VOLUME_ROOT", str(tmp_path / "volume")))
        with bounded_ntfs_volume(volume_root) as volume:
            outcome = qualify_pressure(volume / "receipt-fixture")
        assert not volume.exists(), "detached fixture drive remains visible"
        assert outcome["kernel_errno"] == errno.ENOSPC
        assert outcome["free_at_failure"] != 0 and outcome["ballast_bytes"] != 0
    else:
        outcome = linux_pressure(tmp_path / "receipt-fixture")
        assert outcome["kernel_errno"] == errno.EFBIG
    assert outcome["unpublished_evidence_absent"] is True
    assert outcome["same_target_round_trip_recovered"] is True
    with (tmp_path / "kernel-pressure-proof.json").open("x", encoding="utf-8") as handle:
        json.dump(outcome, handle)
