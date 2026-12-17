# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — persisted journal schema reader tables
"""Choose the field set a persisted journal document is read with.

Every version this reader knows is read with its exact field set: an unknown
key on a known version is refused, as it always was. A document from a newer
writer names the oldest reader that may read it in ``min_reader_version``.

- When that reader is newer than this one, the document is refused with both
  versions named, so the operator knows which Fleet the state needs.
- When this reader is old enough, the document is read as this reader's own
  current version. Every field of that version must be present and valid; only
  unknown top-level keys are dropped. A later write by this reader writes its
  own current version.

A newer writer may therefore declare an older ``min_reader_version`` only when
the top-level fields it adds are safe to drop on such a rewrite.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from synapse_fleet.journal_codec import JournalIntegrityError

VERSION_FIELD = "version"
MIN_READER_VERSION_FIELD = "min_reader_version"


@dataclass(frozen=True)
class SchemaTable:
    """The versions one persisted document kind can be read at.

    Attributes
    ----------
    label : str
        Document name used in bounded errors, such as ``"segment manifest"``.
    current : int
        The version this Fleet writes.
    fields : Mapping[int, frozenset[str]]
        Exact top-level body fields of every readable version.
    min_reader : Mapping[int, int]
        The declared ``min_reader_version`` of every readable version that
        carries the field.
    """

    label: str
    current: int
    fields: Mapping[int, frozenset[str]]
    min_reader: Mapping[int, int]

    def __post_init__(self) -> None:
        """Refuse a table whose current version is unreadable or undeclared."""
        current_fields = self.fields.get(self.current)
        if current_fields is None or self.current not in self.min_reader:
            raise ValueError("the current schema version must be readable and declared")
        if self.current != max(self.fields):
            raise ValueError("the current schema version must be the newest readable one")
        if MIN_READER_VERSION_FIELD not in current_fields:
            raise ValueError("the current schema version must carry min_reader_version")

    @property
    def span(self) -> str:
        """Return the readable versions for operator messages."""
        lowest, highest = min(self.fields), max(self.fields)
        return f"version {lowest}" if lowest == highest else f"versions {lowest}-{highest}"


def _version(value: object, label: str, field: str) -> int:
    """Return one exact positive integer version field."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise JournalIntegrityError(f"{label} {field} must be a positive integer")
    return value


def readable_body(body: Mapping[str, object], table: SchemaTable) -> tuple[int, dict[str, object]]:
    """Return the version to decode a body at and the body restricted to it.

    Parameters
    ----------
    body : Mapping[str, object]
        Checksum-verified top-level document body.
    table : SchemaTable
        Readable versions of this document kind.

    Returns
    -------
    tuple[int, dict[str, object]]
        The version whose exact decoder must read the returned body. A newer
        compatible document comes back as ``table.current``.

    Raises
    ------
    JournalIntegrityError
        If the fields do not match a readable version, the declared reader is
        wrong or newer than this Fleet, or the version is not readable here.
    """
    if VERSION_FIELD not in body:
        raise JournalIntegrityError(f"{table.label} fields are invalid")
    version = _version(body[VERSION_FIELD], table.label, VERSION_FIELD)
    known = table.fields.get(version)
    if known is not None:
        if set(body) != known:
            raise JournalIntegrityError(f"{table.label} fields are invalid")
        declared = table.min_reader.get(version)
        if declared is not None:
            reader = _version(body[MIN_READER_VERSION_FIELD], table.label, MIN_READER_VERSION_FIELD)
            if reader != declared:
                raise JournalIntegrityError(
                    f"{table.label} version {version} must declare min_reader_version {declared}"
                )
        return version, dict(body)
    if version < table.current or MIN_READER_VERSION_FIELD not in body:
        raise JournalIntegrityError(f"unsupported {table.label} version {version}")
    reader = _version(body[MIN_READER_VERSION_FIELD], table.label, MIN_READER_VERSION_FIELD)
    if reader > version:
        raise JournalIntegrityError(
            f"{table.label} min_reader_version {reader} exceeds its version {version}"
        )
    if reader > table.current:
        raise JournalIntegrityError(
            f"{table.label} version {version} needs a reader of version {reader}; "
            f"this Fleet reads {table.span}"
        )
    required = table.fields[table.current]
    if not required <= set(body):
        raise JournalIntegrityError(f"{table.label} fields are invalid")
    projected = {field: body[field] for field in required}
    projected[VERSION_FIELD] = table.current
    projected[MIN_READER_VERSION_FIELD] = table.min_reader[table.current]
    return table.current, projected
