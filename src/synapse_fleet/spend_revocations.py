# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the pool-owner revocations this follower has accepted
"""Keep verified owner revocations so no grant of a fenced epoch starts new work.

When a pool owner fails, its operator signs a revocation of the owner's epoch
(Core :mod:`synapse_channel.core.spend_epoch`) and distributes it to every peer.
This store is the peer's copy, checked against the operator keys pinned in the
Fleet configuration (its ``spend`` section):

- :meth:`RevocationStore.add` accepts a signed revocation only when a pinned key
  verifies it, and records it with that key;
- :meth:`RevocationStore.load` re-verifies every record under the pinned keys on
  each read. A record that names a key which is not pinned, or names keys in any
  malformed way, fails closed: a record never vouches for its own key, so a
  tampered or swapped file cannot unfence an epoch or fence one under a forged key.

The directory is owner-only, and a record is never overwritten.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import cast

from synapse_channel.federation_api.spend import (
    OwnerRevocation,
    SpendEpochError,
    verify_owner_revocation,
)

from synapse_fleet.journal_atomic import open_owner_directory_nofollow
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.safe_input_files import UnsafeInputFileError, read_owner_only_file_nofollow
from synapse_fleet.spend_keys import RevocationKeyError, require_pinned, revocation_keys

_MAX_RECORD_BYTES = 65_536
_RECORD_FIELDS = frozenset({"keys", "document"})


class RevocationStoreError(RuntimeError):
    """A revocation or the store holding it is invalid or unsafe."""


def _canonical(document: object) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


class RevocationStore:
    """An owner-only directory of owner revocations verified under pinned keys.

    Parameters
    ----------
    directory : str | Path
        An existing owner-only directory.
    keys : Mapping[str, str]
        The operator keys pinned in the Fleet configuration: key id to base64 raw
        Ed25519 public key. At least one is required.

    Raises
    ------
    RevocationStoreError
        When the directory is unsafe or the pinned keys are malformed.
    """

    def __init__(self, directory: str | Path, *, keys: Mapping[str, str]) -> None:
        self.directory = Path(directory).expanduser()
        try:
            self._keys = revocation_keys(keys)
        except RevocationKeyError as exc:
            raise RevocationStoreError(f"pinned {exc}") from exc
        try:
            descriptor = open_owner_directory_nofollow(self.directory, label="revocation store")
        except JournalIntegrityError as exc:
            raise RevocationStoreError(str(exc)) from exc
        os.close(cast(int, descriptor))  # not missing_ok, so a descriptor is returned

    def _verify(self, document: object) -> OwnerRevocation:
        try:
            return verify_owner_revocation(document, self._keys)
        except SpendEpochError as exc:
            raise RevocationStoreError(str(exc)) from exc

    def add(self, document: object) -> OwnerRevocation:
        """Verify ``document`` under the pinned keys and record it.

        Parameters
        ----------
        document : object
            The decoded owner revocation document to verify and record.

        Returns
        -------
        OwnerRevocation
            The verified revocation. Adding the same document twice is harmless.

        Raises
        ------
        RevocationStoreError
            When the signature does not verify under a pinned key.
        """
        revocation = self._verify(document)
        signer = {revocation.key_id: self._keys[revocation.key_id]}
        record = _canonical({"keys": signer, "document": document})
        path = self.directory / f"{hashlib.sha256(record).hexdigest()}.json"
        if not path.exists():
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(record)
        return revocation

    def _read_record(self, path: Path) -> OwnerRevocation:
        try:
            raw = read_owner_only_file_nofollow(
                path, label="revocation record", max_bytes=_MAX_RECORD_BYTES
            )
            record: object = json.loads(raw)
        except (UnsafeInputFileError, ValueError) as exc:
            raise RevocationStoreError(
                f"revocation record {path.name} is unreadable: {exc}"
            ) from exc
        if not isinstance(record, dict) or set(record) != _RECORD_FIELDS:
            raise RevocationStoreError(
                f"revocation record {path.name} must hold exactly keys and document"
            )
        try:
            require_pinned(record["keys"], self._keys)
        except RevocationKeyError as exc:
            raise RevocationStoreError(f"revocation record {path.name} is refused: {exc}") from exc
        try:
            return self._verify(record["document"])
        except RevocationStoreError as exc:
            raise RevocationStoreError(f"revocation record {path.name} is invalid: {exc}") from exc

    def load(self) -> tuple[OwnerRevocation, ...]:
        """Return every recorded revocation, re-verified under the pinned keys.

        Returns
        -------
        tuple[OwnerRevocation, ...]
            The revocations, in the order of their record file names.

        Raises
        ------
        RevocationStoreError
            When a record is unreadable or malformed, names a key that is not
            pinned, or no longer verifies.
        """
        return tuple(self._read_record(path) for path in sorted(self.directory.glob("*.json")))
