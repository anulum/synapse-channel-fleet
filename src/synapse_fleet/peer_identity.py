# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — filesystem-safe peer identifier rule
"""Define the single peer identifier rule shared across Fleet modules."""

from __future__ import annotations

import re

PEER_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
"""Filesystem-safe peer identifier pattern."""

__all__ = [
    "PEER_ID_PATTERN",
    "validate_peer_id",
]


def validate_peer_id(peer_id: str) -> None:
    """Require a filesystem-safe peer identifier.

    Parameters
    ----------
    peer_id : str
        Candidate peer id used in file names.

    Raises
    ------
    ValueError
        If the id is empty, starts with punctuation, exceeds 128 characters,
        or contains characters outside the safe set.
    """
    if not PEER_ID_PATTERN.fullmatch(peer_id):
        raise ValueError(
            f"peer_id must match [A-Za-z0-9][A-Za-z0-9._-]* (max 128), got {peer_id!r}"
        )
