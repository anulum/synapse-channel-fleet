# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the pool-owner revocations this follower has accepted (F02 phase 4)
"""Keep verified owner revocations so no grant of a fenced epoch starts new work.

When a pool owner fails, its operator signs a revocation of the owner's epoch
(Core :mod:`synapse_channel.core.spend_epoch`) and distributes it to every peer.
This store is the peer's copy:

- :meth:`RevocationStore.add` accepts a signed revocation only when one of the pool's
  operator keys verifies it, and records it with those keys;
- :meth:`RevocationStore.load` re-verifies every record on each read, so a tampered or
  swapped file fails closed instead of silently unfencing an epoch.

The directory is owner-only, and a record is never overwritten.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import cast

from synapse_channel.core.spend_epoch import (
    OwnerRevocation,
    SpendEpochError,
    verify_owner_revocation,
)

from synapse_fleet.journal_atomic import open_owner_directory_nofollow
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.safe_input_files import UnsafeInputFileError, read_owner_only_file_nofollow

_MAX_RECORD_BYTES = 65_536


class RevocationStoreError(RuntimeError):
    """A revocation or the store holding it is invalid or unsafe."""


def _canonical(document: object) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


class RevocationStore:
    """An owner-only directory of verified owner revocations.

    Parameters
    ----------
    directory : str or Path
        An existing owner-only directory.
    """

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory).expanduser()
        try:
            descriptor = open_owner_directory_nofollow(self.directory, label="revocation store")
        except JournalIntegrityError as exc:
            raise RevocationStoreError(str(exc)) from exc
        os.close(cast(int, descriptor))  # not missing_ok, so a descriptor is returned

    def add(self, document: object, keys: Mapping[str, str]) -> OwnerRevocation:
        """Verify ``document`` with the pool's operator ``keys`` and record it.

        Returns
        -------
        OwnerRevocation
            The verified revocation. Adding the same document twice is harmless.

        Raises
        ------
        RevocationStoreError
            When the signature does not verify under ``keys``.
        """
        try:
            revocation = verify_owner_revocation(document, keys)
        except SpendEpochError as exc:
            raise RevocationStoreError(str(exc)) from exc
        record = _canonical({"keys": dict(keys), "document": document})
        path = self.directory / f"{hashlib.sha256(record).hexdigest()}.json"
        if not path.exists():
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(record)
        return revocation

    def load(self) -> tuple[OwnerRevocation, ...]:
        """Return every recorded revocation, re-verified.

        Raises
        ------
        RevocationStoreError
            When a record is unreadable, malformed or no longer verifies.
        """
        revocations = []
        for path in sorted(self.directory.glob("*.json")):
            try:
                raw = read_owner_only_file_nofollow(
                    path, label="revocation record", max_bytes=_MAX_RECORD_BYTES
                )
                record = json.loads(raw)
                keys = record["keys"]
                revocations.append(verify_owner_revocation(record["document"], keys))
            except (
                UnsafeInputFileError,
                ValueError,
                KeyError,
                TypeError,
                SpendEpochError,
            ) as exc:
                raise RevocationStoreError(
                    f"revocation record {path.name} is invalid: {exc}"
                ) from exc
        return tuple(revocations)
