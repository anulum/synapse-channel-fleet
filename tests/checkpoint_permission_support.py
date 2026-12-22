# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual checkpoint metadata permission changes
"""Revoke only fixture access after validation and restore it after a public read."""

from __future__ import annotations

import errno
import os
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import FrameType

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.journal_filesystem import stat_at


@contextmanager
def deny_checkpoint_metadata(leaf: Path) -> Iterator[list[int]]:
    """Produce a genuine metadata access refusal after the parent is already validated.

    Parameters
    ----------
    leaf : Path
        Disposable owner-only checkpoint leaf; its original writer-created ACL
        has no deny ACE. Only this leaf's metadata/synchronisation access is denied on NT.
        POSIX temporarily removes search access to its owner-only parent.

    Yields
    ------
    list[int]
        Actual kernel permission errno observed using the same public metadata API.
    """
    previous = sys.getprofile()
    assert previous is None
    principal = ""
    if os.name == "nt":
        from synapse_fleet.nt_file_security import current_sid

        principal = "*" + current_sid()
    observations: list[int] = []
    changed = False

    def acl(*arguments: str) -> None:
        """Apply one bounded ACL command only to the disposable checkpoint."""
        subprocess.run(
            ["icacls.exe", str(leaf), *arguments],
            check=True,
            capture_output=True,
            timeout=HANG_GUARD_SECONDS,
        )

    def profile(frame: FrameType, kind: str, argument: object) -> None:
        """Revoke access at the actual metadata lookup and measure the real refusal."""
        nonlocal changed
        if (
            kind == "call"
            and frame.f_code.co_name == "stat_at"
            and frame.f_globals.get("__name__") == "synapse_fleet.journal_filesystem"
            and frame.f_locals.get("name") == leaf.name
        ):
            sys.setprofile(None)
            directory = frame.f_locals["directory"]
            assert isinstance(directory, int)
            changed = True
            if os.name == "nt":
                acl("/deny", principal + ":(RA,S)")
            else:
                leaf.parent.chmod(0o000)
            try:
                stat_at(directory, leaf.name)
            except PermissionError as exc:
                assert exc.errno == errno.EACCES
                observations.append(exc.errno)
            else:
                raise AssertionError("fixture metadata access was not actually denied")

    sys.setprofile(profile)
    try:
        yield observations
    finally:
        sys.setprofile(previous)
        if changed:
            if os.name == "nt":
                acl("/remove:d", principal)
            else:
                leaf.parent.chmod(0o700)
