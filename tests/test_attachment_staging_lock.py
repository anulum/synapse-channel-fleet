# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — one holder of an object's staging at a time
"""The staging lock admits one holder, refuses a second at once and is free again after."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from synapse_fleet.attachment_staging_lock import StagingBusyError, staging_custody


def test_one_holder_at_a_time_and_free_again_after(tmp_path: Path) -> None:
    lock = tmp_path / "object.lock"
    with staging_custody(lock):
        second = staging_custody(lock)
        with pytest.raises(StagingBusyError, match="another transfer"):
            second.__enter__()  # refused before it could hold anything
    with staging_custody(lock):
        assert lock.exists()
    assert lock.exists()  # kept, so no later holder ever locks a different file


@pytest.mark.skipif(os.name == "nt", reason="Windows files carry no POSIX mode bits")
def test_the_lock_file_is_owner_only(tmp_path: Path) -> None:
    lock = tmp_path / "object.lock"
    with staging_custody(lock):
        assert stat.S_IMODE(lock.stat().st_mode) == 0o600
