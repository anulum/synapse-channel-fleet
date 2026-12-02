# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the operator keys a Fleet config pins for owner revocations
"""Validate the operator public keys that may sign a pool owner's revocation.

The keys are pinned in the versioned Fleet configuration (its ``spend`` section).
A revocation verifies only under one of them, and a key recorded beside a
revocation counts only when it is that pinned key, so no record vouches for
itself. Each key is the exact base64 spelling of a raw 32-byte Ed25519 public
key, decoded strictly, and each key id is a plain token (Core's pool-id rule).
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Mapping
from types import MappingProxyType

_KEY_ID_PATTERN = re.compile(r"[A-Za-z0-9._:/@-]{1,128}")
_ED25519_PUBLIC_KEY_BYTES = 32


class RevocationKeyError(ValueError):
    """A pinned or recorded revocation key is malformed, or is not a pinned key."""


def _public_key(key_id: str, value: object) -> str:
    """Return ``value`` when it is the exact base64 text of a raw Ed25519 public key."""
    if not isinstance(value, str):
        raise RevocationKeyError(f"revocation key {key_id!r} must be base64 text")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise RevocationKeyError(f"revocation key {key_id!r} is not strict base64") from None
    if len(raw) != _ED25519_PUBLIC_KEY_BYTES or base64.b64encode(raw).decode("ascii") != value:
        raise RevocationKeyError(
            f"revocation key {key_id!r} must be the base64 of a 32-byte Ed25519 public key"
        )
    return value


def revocation_keys(value: object) -> Mapping[str, str]:
    """Return a read-only copy of operator revocation keys after checking each one.

    Parameters
    ----------
    value : object
        A mapping of key id to base64 raw Ed25519 public key.

    Returns
    -------
    Mapping[str, str]
        The same keys, read-only.

    Raises
    ------
    RevocationKeyError
        When ``value`` is not a non-empty mapping, a key id is not a plain token,
        or a key is not the exact strict base64 of a 32-byte public key.
    """
    if not isinstance(value, Mapping) or not value:
        raise RevocationKeyError("revocation keys must map at least one key id to a public key")
    checked: dict[str, str] = {}
    for key_id, public in value.items():
        if not isinstance(key_id, str) or _KEY_ID_PATTERN.fullmatch(key_id) is None:
            raise RevocationKeyError("a revocation key id must match [A-Za-z0-9._:/@-]{1,128}")
        checked[key_id] = _public_key(key_id, public)
    return MappingProxyType(checked)


def require_pinned(recorded: object, pinned: Mapping[str, str]) -> None:
    """Refuse recorded keys unless each one is exactly a pinned key.

    Parameters
    ----------
    recorded : object
        The keys a revocation record names.
    pinned : Mapping[str, str]
        The operator keys pinned in the Fleet configuration.

    Raises
    ------
    RevocationKeyError
        When ``recorded`` is malformed, or names a key id that is not pinned or a
        key that differs from the pinned one.
    """
    for key_id, public in revocation_keys(recorded).items():
        if pinned.get(key_id) != public:
            raise RevocationKeyError(f"revocation key {key_id!r} is not a pinned key")
