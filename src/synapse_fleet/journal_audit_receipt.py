# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — signed peer-mirror commitments and offline equality checks
"""Build and verify signed Merkle commitments for Fleet peer mirrors."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from synapse_channel.federation_api.receipts import (
    check_receipt_merkle_signature,
    load_receipt_verification_key,
)

from synapse_fleet.journal_audit_files import (
    AUDIT_RECEIPT_SCHEMA_VERSION,
    MIRROR_RECEIPT_KIND,
    SOURCE_RECEIPT_KIND,
    AuditCommitment,
    commitment_view,
    describe_view,
    extract_audit_commitment,
    read_audit_receipt,
    receipt_schema_version,
    valid_audit_identifier,
)
from synapse_fleet.journal_codec import JournalIntegrityError


@dataclass(frozen=True)
class AuditEquality:
    """Verified equality between two independently signed log commitments.

    Attributes
    ----------
    peer_id : str
        Fleet mirror label carried by the mirror receipt. The signatures cover
        the Merkle commitments; trust in the label comes from the operator's
        receipt-transfer ceremony.
    root : str
        Shared RFC 6962 root in lowercase hexadecimal.
    tree_size : int
        Number of events committed by both receipts.
    first_seq : int
        First sequence number of the shared source range.
    last_seq : int
        Last sequence number of the shared source range.
    source_through_seq : int
        Query boundary the source signer recorded; zero means it used its
        complete current log.
    mirror_through_seq : int
        Query boundary the mirror signer recorded; zero means it used its
        complete current log. It need not equal ``source_through_seq`` when the
        mirror explicitly commits the source receipt's ``last_seq`` prefix.
    source_key_id : str
        Fingerprint of the trusted key that signed the source receipt.
    mirror_key_id : str
        Fingerprint of the trusted key that signed the mirror receipt; it
        differs from ``source_key_id``.
    view : str
        The view both signed commitments name: Fleet's mirror view, or
        ``"raw"`` for two commitments that name none.
    """

    peer_id: str
    root: str
    tree_size: int
    first_seq: int
    last_seq: int
    source_through_seq: int
    mirror_through_seq: int
    source_key_id: str
    mirror_key_id: str
    view: str

    def to_dict(self) -> dict[str, object]:
        """Return the stable machine-readable equality verdict.

        Returns
        -------
        dict[str, object]
            Versioned positive verdict with the shared view, both key ids and
            prefix boundaries.
        """
        return {
            "schema_version": AUDIT_RECEIPT_SCHEMA_VERSION,
            "status": "verified",
            "view": self.view,
            "root": self.root,
            "tree_size": self.tree_size,
            "first_seq": self.first_seq,
            "last_seq": self.last_seq,
            "source": {
                "key_id": self.source_key_id,
                "through_seq": self.source_through_seq,
            },
            "mirror": {
                "key_id": self.mirror_key_id,
                "through_seq": self.mirror_through_seq,
                "peer_id": self.peer_id,
            },
        }

    def render(self) -> str:
        """Return one concise operator-facing equality confirmation.

        Returns
        -------
        str
            Shared view, root, sequence bounds, and both attesting key ids.
        """
        return (
            f"audit equality verified: view={self.view} root={self.root} "
            f"events={self.tree_size} "
            f"seq={self.first_seq}..{self.last_seq} source_key={self.source_key_id} "
            f"mirror_key={self.mirror_key_id} mirror_peer={self.peer_id}"
        )


@dataclass(frozen=True)
class VerifiedAuditCommitment:
    """One signature-verified source commitment.

    Attributes
    ----------
    commitment : AuditCommitment
        Validated Core-compatible log state.
    key_id : str
        Trusted public-key fingerprint that verified the receipt signature.
    source_id : str | None
        Fleet source label when the receipt uses the Fleet schema; ``None``
        for a compatible Core release receipt.
    view : str
        The view the signed commitment names, or ``"raw"`` when it names none.
    """

    commitment: AuditCommitment
    key_id: str
    source_id: str | None
    view: str


def verify_source_receipt(
    *,
    receipt_path: str | Path,
    key_path: str | Path,
) -> VerifiedAuditCommitment:
    """Verify one source receipt before a mirror commits its stated prefix.

    Fleet-native source receipts require the current or legacy schema, the
    source kind, and a safe source identifier. A Core release receipt without
    Fleet's ``receipt_kind`` remains accepted because it uses the same signed
    Merkle envelope. A current receipt must name Fleet's mirror view inside its
    signed commitment; a legacy or Core receipt names none and commits the raw
    journal.

    Parameters
    ----------
    receipt_path : str | Path
        Bounded source receipt transferred to the mirror host.
    key_path : str | Path
        Explicitly trusted source-host public verification key.

    Returns
    -------
    VerifiedAuditCommitment
        Validated commitment and the key fingerprint that attested it.

    Raises
    ------
    JournalIntegrityError
        If the receipt schema, identifier, view, commitment, or signature is
        refused.
    """
    receipt = read_audit_receipt(receipt_path, label="source")
    commitment = extract_audit_commitment(receipt, label="source")
    kind = receipt.get("receipt_kind")
    source_id: str | None = None
    if kind is not None:
        if kind != SOURCE_RECEIPT_KIND:
            raise JournalIntegrityError(f"source receipt kind must be {SOURCE_RECEIPT_KIND!r}")
        receipt_schema_version(receipt, label="source")
        raw_source_id = receipt.get("source_id")
        if not valid_audit_identifier(raw_source_id):
            raise JournalIntegrityError("source receipt has an invalid source_id")
        source_id = raw_source_id
    view = commitment_view(receipt, label="source")
    key = load_receipt_verification_key(key_path)
    check = check_receipt_merkle_signature(
        receipt,
        trusted_keys={key.key_id: key.public_key},
    )
    if check.status != "pass":
        raise JournalIntegrityError(f"source receipt signature refused: {check.reason}")
    return VerifiedAuditCommitment(
        commitment=commitment,
        key_id=key.key_id,
        source_id=source_id,
        view=view,
    )


def verify_audit_equality(
    *,
    source_receipt_path: str | Path,
    mirror_receipt_path: str | Path,
    source_key_path: str | Path,
    mirror_key_path: str | Path,
) -> AuditEquality:
    """Verify two signed receipts offline and require equal committed log state.

    Parameters
    ----------
    source_receipt_path : str | Path
        Signed receipt of the source hub.
    mirror_receipt_path : str | Path
        Signed receipt of the Fleet peer mirror.
    source_key_path : str | Path
        Explicitly trusted public verification-key document of the source
        machine.
    mirror_key_path : str | Path
        Explicitly trusted public verification-key document of the mirror
        machine.

    Returns
    -------
    AuditEquality
        Positive verdict containing the shared root and both attesting key ids.

    Raises
    ------
    JournalIntegrityError
        If a receipt is malformed, unsigned, signed by the wrong key, uses the
        same deployment key on both sides, names an unknown view, commits a
        different view from the other receipt (a viewed source against a raw
        mirror, or the reverse), or commits a different log state.
    """
    source_verified = verify_source_receipt(
        receipt_path=source_receipt_path,
        key_path=source_key_path,
    )
    mirror = read_audit_receipt(mirror_receipt_path, label="mirror")
    mirror_commitment = extract_audit_commitment(mirror, label="mirror")

    if mirror.get("receipt_kind") != MIRROR_RECEIPT_KIND:
        raise JournalIntegrityError(f"mirror receipt kind must be {MIRROR_RECEIPT_KIND!r}")
    receipt_schema_version(mirror, label="mirror")
    peer_id = mirror.get("peer_id")
    if not valid_audit_identifier(peer_id):
        raise JournalIntegrityError("mirror receipt has an invalid peer_id")
    if source_verified.source_id is not None and source_verified.source_id != peer_id:
        raise JournalIntegrityError(
            "source receipt source_id and mirror receipt peer_id must match"
        )
    mirror_view = commitment_view(mirror, label="mirror")

    mirror_key = load_receipt_verification_key(mirror_key_path)
    if source_verified.key_id == mirror_key.key_id:
        raise JournalIntegrityError(
            "source and mirror receipts require distinct deployment signing keys"
        )

    mirror_check = check_receipt_merkle_signature(
        mirror,
        trusted_keys={mirror_key.key_id: mirror_key.public_key},
    )
    if mirror_check.status != "pass":
        raise JournalIntegrityError(f"mirror receipt signature refused: {mirror_check.reason}")

    if source_verified.view != mirror_view:
        raise JournalIntegrityError(
            "audit equality refused: the source receipt commits "
            f"{describe_view(source_verified.view)} but the mirror receipt commits "
            f"{describe_view(mirror_view)}"
        )
    if (
        source_verified.commitment.root,
        source_verified.commitment.tree_size,
        source_verified.commitment.first_seq,
        source_verified.commitment.last_seq,
    ) != (
        mirror_commitment.root,
        mirror_commitment.tree_size,
        mirror_commitment.first_seq,
        mirror_commitment.last_seq,
    ):
        raise JournalIntegrityError(
            "audit equality refused: source and mirror commit different log states "
            f"(source root {source_verified.commitment.root}, mirror root "
            f"{mirror_commitment.root})"
        )

    return AuditEquality(
        peer_id=peer_id,
        root=source_verified.commitment.root,
        tree_size=source_verified.commitment.tree_size,
        first_seq=source_verified.commitment.first_seq,
        last_seq=source_verified.commitment.last_seq,
        source_through_seq=source_verified.commitment.through_seq,
        mirror_through_seq=mirror_commitment.through_seq,
        source_key_id=source_verified.key_id,
        mirror_key_id=mirror_key.key_id,
        view=mirror_view,
    )
