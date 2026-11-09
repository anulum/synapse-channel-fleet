# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — open journal directories that must already exist
"""Open owner-only journal directories that must already exist.

``open_owner_directory_nofollow`` and ``open_owner_subdirectory_nofollow`` return
``int | None`` because one flag lets them report an absent directory as ``None``.
Callers that need the directory used to narrow that type with a guard that could
never run. These two functions do the narrowing once: they ask for ``None`` on
absence and turn it into the same refusal the openers raise themselves, so the
result is always a held descriptor.
"""

from __future__ import annotations

from pathlib import Path

from synapse_fleet.journal_atomic import (
    open_owner_directory_nofollow,
    open_owner_subdirectory_nofollow,
)
from synapse_fleet.journal_codec import JournalIntegrityError


def require_owner_directory(path: Path, *, label: str) -> int:
    """Open one existing owner-only directory without following links.

    Parameters
    ----------
    path : pathlib.Path
        Directory whose whole component chain is opened without following links.
    label : str
        Bounded object name used only in errors.

    Returns
    -------
    int
        Held directory descriptor; the caller closes it.

    Raises
    ------
    JournalIntegrityError
        If the directory is absent, or if it is unsafe as
        ``open_owner_directory_nofollow`` defines.
    """
    descriptor = open_owner_directory_nofollow(path, label=label, missing_ok=True)
    if descriptor is None:
        raise JournalIntegrityError(f"cannot open {label}: path is missing")
    return descriptor


def require_owner_subdirectory(parent_descriptor: int, name: str, *, label: str) -> int:
    """Open one existing owner-only child directory of a held parent.

    Parameters
    ----------
    parent_descriptor : int
        Held descriptor of the validated parent directory.
    name : str
        One relative leaf name.
    label : str
        Bounded object name used only in errors.

    Returns
    -------
    int
        Held child descriptor; the caller closes it.

    Raises
    ------
    JournalIntegrityError
        If the child is absent, or if it is unsafe as
        ``open_owner_subdirectory_nofollow`` defines.
    """
    descriptor = open_owner_subdirectory_nofollow(
        parent_descriptor, name, label=label, missing_ok=True
    )
    if descriptor is None:
        raise JournalIntegrityError(f"cannot open {label}: path is missing")
    return descriptor
