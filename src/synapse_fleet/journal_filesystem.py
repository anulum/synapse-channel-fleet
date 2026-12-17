# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — platform journal metadata and enumeration
"""Select descriptor-relative journal metadata operations for the actual host."""

from __future__ import annotations

import errno
import os
import stat
from collections.abc import Iterator
from pathlib import Path


def stat_at(directory: int, name: str, *, allow_replacement: bool = False) -> os.stat_result:
    """Stat one literal leaf beneath the retained no-follow directory.

    Parameters
    ----------
    directory : int
        Held directory descriptor retained by the caller.
    name : str
        One relative, non-special leaf without a NUL character.
    allow_replacement : bool, default=False
        Permit native snapshot metadata lookup while its filename is replaced.

    Returns
    -------
    os.stat_result
        Metadata for the named leaf, without following a symbolic link.

    Raises
    ------
    OSError
        If the name is invalid, the retained parent is not a directory,
        or the native metadata lookup fails.
    """
    if not name or name in {".", ".."} or "\x00" in name or Path(name).parts != (name,):
        raise OSError(errno.EINVAL, "name must be one relative leaf")
    if not stat.S_ISDIR(os.fstat(directory).st_mode):
        raise OSError(errno.ENOTDIR, "metadata parent must be a directory")
    if os.name == "nt":
        from synapse_fleet.nt_file_ops import stat_leaf_at

        return stat_leaf_at(directory, name, allow_replacement=allow_replacement)
    return os.stat(name, dir_fd=directory, follow_symlinks=False)


def names_at(directory: int) -> Iterator[str]:
    """Enumerate one retained directory with caller-owned safety bounds."""
    if os.name == "nt":
        from synapse_fleet.nt_file_ops import directory_names_at

        yield from directory_names_at(directory)
        return
    with os.scandir(directory) as entries:
        for entry in entries:
            yield entry.name
