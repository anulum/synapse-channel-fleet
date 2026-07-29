# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — non-POSIX journal directory fail-closed contract
"""Prove unsupported Windows journal state never begins path mutation."""

from pathlib import Path

import pytest

from synapse_fleet import journal_atomic
from synapse_fleet.journal_codec import JournalIntegrityError


@pytest.mark.parametrize("operation", ["ensure", "open"])
def test_windows_journal_directory_custody_fails_before_filesystem_access(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
) -> None:
    """Windows state custody stays unavailable until the whole stack is native."""
    target = tmp_path / "state" / "journal"
    filesystem_calls: list[str] = []

    def unexpected_filesystem_call(*_args: object, **_kwargs: object) -> int:
        filesystem_calls.append("called")
        raise AssertionError("non-POSIX custody touched the filesystem")

    with monkeypatch.context() as patch:
        patch.setattr(journal_atomic.os, "name", "nt")
        patch.setattr(journal_atomic.os, "open", unexpected_filesystem_call)
        patch.setattr(journal_atomic.os, "mkdir", unexpected_filesystem_call)

        with pytest.raises(
            JournalIntegrityError,
            match="secure directory traversal is unavailable",
        ):
            if operation == "ensure":
                journal_atomic.ensure_owner_directory(
                    target,
                    label="peer-journal directory",
                )
            else:
                journal_atomic.open_owner_directory_nofollow(
                    target,
                    label="peer-journal directory",
                )

    assert filesystem_calls == []
    assert not target.exists()
