# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for opening journal directories that must exist
"""Required owner directories open, refuse absence, and keep the opener's safety refusals."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from synapse_fleet.journal_atomic import ensure_owner_directory
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_directories import require_owner_directory, require_owner_subdirectory


def _is_directory(descriptor: int) -> bool:
    """Return whether a held descriptor names a directory, then close it."""
    try:
        return stat.S_ISDIR(os.fstat(descriptor).st_mode)
    finally:
        os.close(descriptor)


def test_an_existing_owner_directory_and_child_are_opened(tmp_path: Path) -> None:
    """Existing owner-only directories come back as held directory descriptors."""
    root = tmp_path / "state"
    ensure_owner_directory(root / "journal", label="journal")
    parent = require_owner_directory(root, label="state")
    try:
        assert _is_directory(require_owner_subdirectory(parent, "journal", label="journal"))
    finally:
        os.close(parent)
    assert _is_directory(require_owner_directory(root / "journal", label="journal"))


def test_an_absent_directory_or_child_is_refused_as_missing(tmp_path: Path) -> None:
    """Absence is a refusal naming the object, never a descriptor or ``None``."""
    root = tmp_path / "state"
    with pytest.raises(JournalIntegrityError, match=r"cannot open state: path is missing"):
        require_owner_directory(root, label="state")
    ensure_owner_directory(root, label="state")
    parent = require_owner_directory(root, label="state")
    try:
        with pytest.raises(JournalIntegrityError, match=r"cannot open cursor: path is missing"):
            require_owner_subdirectory(parent, "cursor", label="cursor")
    finally:
        os.close(parent)


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits define the unsafe directory")
def test_an_unsafe_directory_keeps_the_opener_refusal(tmp_path: Path) -> None:
    """A present but group-readable directory is refused as unsafe, not reported missing."""
    root = tmp_path / "state"
    ensure_owner_directory(root / "journal", label="journal")
    (root / "journal").chmod(0o750)
    with pytest.raises(JournalIntegrityError, match="effective-user-owned mode 0700"):
        require_owner_directory(root / "journal", label="journal")
    parent = require_owner_directory(root, label="state")
    try:
        with pytest.raises(JournalIntegrityError, match="effective-user-owned mode 0700"):
            require_owner_subdirectory(parent, "journal", label="journal")
    finally:
        os.close(parent)
