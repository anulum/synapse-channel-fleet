# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — immutable journal segment manifest
"""Encode the ordered checksum chain for one peer's sealed segments."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import cast

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_manifest_codec import (
    canonical_json_bytes,
    decode_manifest_envelope,
    encode_manifest_envelope,
    sha256_hex,
)

MANIFEST_VERSION = 1
"""Current journal segment-manifest schema version."""

_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
_SEGMENT_NAME_PATTERN = re.compile(r"[0-9]{20}-[0-9]{20}-[0-9]{20}-[0-9a-f]{16}\.jsonl")
_RECORD_FIELDS = frozenset(
    {
        "ordinal",
        "filename",
        "first_seq",
        "last_seq",
        "event_count",
        "byte_count",
        "sha256",
        "previous_chain_sha256",
        "chain_sha256",
    }
)
_MANIFEST_FIELDS = frozenset(
    {
        "version",
        "peer_id",
        "base_last_seq",
        "base_chain_sha256",
        "next_ordinal",
        "segments",
    }
)


def _integer(value: object, label: str, *, positive: bool = False) -> int:
    """Return one exact integer with the requested lower bound."""
    minimum = 1 if positive else 0
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        qualifier = "positive" if positive else "non-negative"
        raise JournalIntegrityError(f"{label} must be a {qualifier} integer")
    return value


def _digest(value: object, label: str, *, optional: bool = False) -> str | None:
    """Return one exact lowercase SHA-256 digest."""
    if optional and value is None:
        return None
    if not isinstance(value, str) or _SHA256_PATTERN.fullmatch(value) is None:
        raise JournalIntegrityError(f"{label} must be a lowercase SHA-256 digest")
    return value


def _segment_filename(ordinal: int, first_seq: int, last_seq: int, digest: str) -> str:
    """Return the canonical immutable segment filename."""
    return f"{ordinal:020d}-{first_seq:020d}-{last_seq:020d}-{digest[:16]}.jsonl"


def _record_chain_body(
    *,
    ordinal: int,
    filename: str,
    first_seq: int,
    last_seq: int,
    event_count: int,
    byte_count: int,
    sha256: str,
    previous_chain_sha256: str | None,
) -> dict[str, object]:
    """Return the exact record body covered by its chain digest."""
    return {
        "ordinal": ordinal,
        "filename": filename,
        "first_seq": first_seq,
        "last_seq": last_seq,
        "event_count": event_count,
        "byte_count": byte_count,
        "sha256": sha256,
        "previous_chain_sha256": previous_chain_sha256,
    }


@dataclass(frozen=True)
class SegmentRecord:
    """One immutable peer-journal segment and its checksum-chain link.

    Parameters
    ----------
    ordinal : int
        Monotonic segment number, starting at one and never reused.
    filename : str
        Canonical basename derived from ordinal, range, and content digest.
    first_seq, last_seq : int
        Inclusive event sequence range.
    event_count : int
        Strictly decoded events in the file.
    byte_count : int
        Exact file length.
    sha256 : str
        SHA-256 of the immutable JSONL bytes.
    previous_chain_sha256 : str | None
        Prior segment chain head, or ``None`` before the first segment.
    chain_sha256 : str
        SHA-256 over every preceding field.
    """

    ordinal: int
    filename: str
    first_seq: int
    last_seq: int
    event_count: int
    byte_count: int
    sha256: str
    previous_chain_sha256: str | None
    chain_sha256: str

    def __post_init__(self) -> None:
        """Validate range, filename, content digest, and chain digest."""
        _integer(self.ordinal, "segment ordinal", positive=True)
        _integer(self.first_seq, "segment first_seq", positive=True)
        _integer(self.last_seq, "segment last_seq", positive=True)
        _integer(self.event_count, "segment event_count", positive=True)
        _integer(self.byte_count, "segment byte_count", positive=True)
        content_digest = _digest(self.sha256, "segment sha256")
        previous = _digest(
            self.previous_chain_sha256,
            "segment previous_chain_sha256",
            optional=True,
        )
        chain = _digest(self.chain_sha256, "segment chain_sha256")
        if self.first_seq > self.last_seq:
            raise JournalIntegrityError("segment first_seq must not exceed last_seq")
        if (
            not isinstance(self.filename, str)
            or _SEGMENT_NAME_PATTERN.fullmatch(self.filename) is None
        ):
            raise JournalIntegrityError("segment filename is not canonical")
        expected_filename = _segment_filename(
            self.ordinal,
            self.first_seq,
            self.last_seq,
            cast("str", content_digest),
        )
        if self.filename != expected_filename:
            raise JournalIntegrityError("segment filename does not match its range and digest")
        expected_chain = sha256_hex(
            canonical_json_bytes(
                _record_chain_body(
                    ordinal=self.ordinal,
                    filename=self.filename,
                    first_seq=self.first_seq,
                    last_seq=self.last_seq,
                    event_count=self.event_count,
                    byte_count=self.byte_count,
                    sha256=cast("str", content_digest),
                    previous_chain_sha256=previous,
                )
            )
        )
        if chain != expected_chain:
            raise JournalIntegrityError("segment chain digest does not match its record")

    @classmethod
    def create(
        cls,
        *,
        ordinal: int,
        first_seq: int,
        last_seq: int,
        event_count: int,
        data: bytes,
        previous_chain_sha256: str | None,
    ) -> SegmentRecord:
        """Build a record from verified immutable segment bytes.

        Parameters
        ----------
        ordinal, first_seq, last_seq, event_count : int
            Verified segment identity and range metadata.
        data : bytes
            Exact JSONL bytes to seal.
        previous_chain_sha256 : str | None
            Current manifest chain head.

        Returns
        -------
        SegmentRecord
            Fully validated record with content and chain digests.
        """
        content_digest = sha256_hex(data)
        filename = _segment_filename(ordinal, first_seq, last_seq, content_digest)
        body = _record_chain_body(
            ordinal=ordinal,
            filename=filename,
            first_seq=first_seq,
            last_seq=last_seq,
            event_count=event_count,
            byte_count=len(data),
            sha256=content_digest,
            previous_chain_sha256=previous_chain_sha256,
        )
        return cls(
            ordinal=ordinal,
            filename=filename,
            first_seq=first_seq,
            last_seq=last_seq,
            event_count=event_count,
            byte_count=len(data),
            sha256=content_digest,
            previous_chain_sha256=previous_chain_sha256,
            chain_sha256=sha256_hex(canonical_json_bytes(body)),
        )

    def to_dict(self) -> dict[str, object]:
        """Return the strict manifest record mapping."""
        return {
            **_record_chain_body(
                ordinal=self.ordinal,
                filename=self.filename,
                first_seq=self.first_seq,
                last_seq=self.last_seq,
                event_count=self.event_count,
                byte_count=self.byte_count,
                sha256=self.sha256,
                previous_chain_sha256=self.previous_chain_sha256,
            ),
            "chain_sha256": self.chain_sha256,
        }

    @classmethod
    def from_dict(cls, value: object) -> SegmentRecord:
        """Decode one exact record mapping.

        Parameters
        ----------
        value : object
            Candidate decoded JSON object.

        Returns
        -------
        SegmentRecord
            Validated record.
        """
        if not isinstance(value, dict) or set(value) != _RECORD_FIELDS:
            raise JournalIntegrityError("segment record fields are invalid")
        record = cast("dict[str, object]", value)
        return cls(
            ordinal=_integer(record["ordinal"], "segment ordinal", positive=True),
            filename=cast("str", record["filename"]),
            first_seq=_integer(record["first_seq"], "segment first_seq", positive=True),
            last_seq=_integer(record["last_seq"], "segment last_seq", positive=True),
            event_count=_integer(record["event_count"], "segment event_count", positive=True),
            byte_count=_integer(record["byte_count"], "segment byte_count", positive=True),
            sha256=cast("str", _digest(record["sha256"], "segment sha256")),
            previous_chain_sha256=_digest(
                record["previous_chain_sha256"],
                "segment previous_chain_sha256",
                optional=True,
            ),
            chain_sha256=cast("str", _digest(record["chain_sha256"], "segment chain_sha256")),
        )


@dataclass(frozen=True)
class SegmentManifest:
    """Ordered retained segment chain with one pruned-prefix anchor."""

    peer_id: str
    base_last_seq: int = 0
    base_chain_sha256: str | None = None
    next_ordinal: int = 1
    segments: tuple[SegmentRecord, ...] = ()

    def __post_init__(self) -> None:
        """Validate the base anchor and every retained chain link."""
        if not isinstance(self.peer_id, str) or not self.peer_id:
            raise JournalIntegrityError("segment manifest peer_id must be non-empty")
        _integer(self.base_last_seq, "manifest base_last_seq")
        base_chain = _digest(
            self.base_chain_sha256,
            "manifest base_chain_sha256",
            optional=True,
        )
        _integer(self.next_ordinal, "manifest next_ordinal", positive=True)
        if (self.base_last_seq == 0) != (base_chain is None):
            raise JournalIntegrityError(
                "manifest base sequence and chain must be both empty or set"
            )
        previous_chain = base_chain
        previous_last = self.base_last_seq
        previous_ordinal = 0
        for record in self.segments:
            if record.ordinal <= previous_ordinal or record.ordinal >= self.next_ordinal:
                raise JournalIntegrityError("segment ordinals are not strictly ordered")
            if record.first_seq <= previous_last:
                raise JournalIntegrityError("segment sequence ranges overlap or reorder")
            if record.previous_chain_sha256 != previous_chain:
                raise JournalIntegrityError("segment checksum chain is discontinuous")
            previous_chain = record.chain_sha256
            previous_last = record.last_seq
            previous_ordinal = record.ordinal

    @property
    def head_chain_sha256(self) -> str | None:
        """Return the latest retained or pruned chain head."""
        return self.segments[-1].chain_sha256 if self.segments else self.base_chain_sha256

    @property
    def sealed_last_seq(self) -> int:
        """Return the highest sequence covered by a sealed segment."""
        return self.segments[-1].last_seq if self.segments else self.base_last_seq

    def append(self, record: SegmentRecord) -> SegmentManifest:
        """Return a manifest extended by one validated chain record."""
        return SegmentManifest(
            peer_id=self.peer_id,
            base_last_seq=self.base_last_seq,
            base_chain_sha256=self.base_chain_sha256,
            next_ordinal=record.ordinal + 1,
            segments=(*self.segments, record),
        )

    def prune_through(
        self, chain_sha256: str | None
    ) -> tuple[SegmentManifest, tuple[SegmentRecord, ...]]:
        """Move a verified retained prefix into the compact base anchor.

        Parameters
        ----------
        chain_sha256 : str | None
            Last covered segment chain from a verified checkpoint.

        Returns
        -------
        tuple[SegmentManifest, tuple[SegmentRecord, ...]]
            Compact target manifest and records whose files may be removed.

        Raises
        ------
        JournalIntegrityError
            If the requested chain is not retained or already the base.
        """
        if chain_sha256 is None or chain_sha256 == self.base_chain_sha256:
            return self, ()
        for index, record in enumerate(self.segments):
            if record.chain_sha256 == chain_sha256:
                removed = self.segments[: index + 1]
                return (
                    SegmentManifest(
                        peer_id=self.peer_id,
                        base_last_seq=record.last_seq,
                        base_chain_sha256=record.chain_sha256,
                        next_ordinal=self.next_ordinal,
                        segments=self.segments[index + 1 :],
                    ),
                    removed,
                )
        raise JournalIntegrityError("checkpoint segment chain is not retained by the manifest")

    def to_dict(self) -> dict[str, object]:
        """Return the strict version-one manifest mapping."""
        return {
            "version": MANIFEST_VERSION,
            "peer_id": self.peer_id,
            "base_last_seq": self.base_last_seq,
            "base_chain_sha256": self.base_chain_sha256,
            "next_ordinal": self.next_ordinal,
            "segments": [record.to_dict() for record in self.segments],
        }

    def to_bytes(self) -> bytes:
        """Return a checksummed canonical JSON manifest."""
        return encode_manifest_envelope(self.to_dict())


def decode_manifest(raw: bytes, peer_id: str) -> SegmentManifest:
    """Decode and verify one checksummed version-one manifest.

    Parameters
    ----------
    raw : bytes
        Exact manifest bytes.
    peer_id : str
        Expected peer identifier from the filesystem path.

    Returns
    -------
    SegmentManifest
        Strict manifest and checksum chain.

    Raises
    ------
    JournalIntegrityError
        If JSON, fields, checksum, version, peer, or chain validation fails.
    """
    body = decode_manifest_envelope(raw)
    if set(body) != _MANIFEST_FIELDS:
        raise JournalIntegrityError("segment manifest fields are invalid")
    manifest = body
    version = _integer(manifest["version"], "manifest version", positive=True)
    if version != MANIFEST_VERSION:
        raise JournalIntegrityError(f"unsupported segment manifest version {version}")
    stored_peer = manifest["peer_id"]
    if not isinstance(stored_peer, str) or stored_peer != peer_id:
        raise JournalIntegrityError("segment manifest peer_id does not match its path")
    raw_segments = manifest["segments"]
    if not isinstance(raw_segments, list):
        raise JournalIntegrityError("segment manifest segments must be a list")
    return SegmentManifest(
        peer_id=stored_peer,
        base_last_seq=_integer(manifest["base_last_seq"], "manifest base_last_seq"),
        base_chain_sha256=_digest(
            manifest["base_chain_sha256"],
            "manifest base_chain_sha256",
            optional=True,
        ),
        next_ordinal=_integer(manifest["next_ordinal"], "manifest next_ordinal", positive=True),
        segments=tuple(SegmentRecord.from_dict(record) for record in raw_segments),
    )
