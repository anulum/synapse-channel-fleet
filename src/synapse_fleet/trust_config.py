# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict operator trust configuration
"""Decode the versioned operator trust configuration without coercion."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from synapse_fleet.safe_input_files import UnsafeInputFileError, read_regular_file_nofollow

TRUST_CONFIG_VERSION = 1
"""Current operator trust-config schema version."""

_REQUIRED_PEER_FIELDS = frozenset({"domain_id", "namespace", "signing_key_ids", "certfiles"})
_ALLOWED_PEER_FIELDS = _REQUIRED_PEER_FIELDS | {"revoked"}


class FleetTrustError(RuntimeError):
    """The live trust snapshot is malformed, incomplete, or inaccessible."""


@dataclass(frozen=True)
class PeerTrust:
    """Configured trust material for one followed peer.

    Attributes
    ----------
    domain_id : str
        Peer trust-domain id used by the federation and mTLS policies.
    namespace : str
        Namespace pulled from the peer.
    signing_key_ids : tuple[str, ...]
        Signing-key ids accepted during the current rotation overlap.
    certfiles : tuple[str, ...]
        Absolute certificate paths accepted during the current rotation overlap.
    revoked : bool, default=False
        Operator kill switch; a revoked entry refuses every poll.
    """

    domain_id: str
    namespace: str
    signing_key_ids: tuple[str, ...]
    certfiles: tuple[str, ...]
    revoked: bool = False


def read_trust_bytes(path: Path, label: str) -> bytes:
    """Read one live-trust input.

    Parameters
    ----------
    path : Path
        File to read exactly once for the current snapshot attempt.
    label : str
        Bounded operator-facing name for the input.

    Returns
    -------
    bytes
        Exact file contents.

    Raises
    ------
    FleetTrustError
        If the file is missing, unreadable, or otherwise inaccessible.
    """
    try:
        return read_regular_file_nofollow(path, label=label)
    except UnsafeInputFileError as exc:
        raise FleetTrustError(f"{label} unreadable ({path}): {exc}") from None


def parse_json_object(raw: bytes, label: str) -> dict[str, object]:
    """Decode a UTF-8 JSON object without top-level type coercion.

    Parameters
    ----------
    raw : bytes
        Captured JSON document.
    label : str
        Operator-facing input name used in errors.

    Returns
    -------
    dict[str, object]
        Decoded object with string keys.

    Raises
    ------
    FleetTrustError
        If the bytes are not valid UTF-8 JSON or the root is not an object.
    """
    try:
        document: object = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FleetTrustError(f"{label} is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise FleetTrustError(f"{label} must be a JSON object")
    return cast("dict[str, object]", document)


def require_nonempty_string(value: object, label: str) -> str:
    """Validate and strip an exact non-empty string.

    Parameters
    ----------
    value : object
        Decoded JSON value.
    label : str
        Field name used in errors.

    Returns
    -------
    str
        Stripped string.

    Raises
    ------
    FleetTrustError
        If the value is not a string or contains only whitespace.
    """
    if not isinstance(value, str) or not value.strip():
        raise FleetTrustError(f"{label} must be a non-empty string")
    return value.strip()


def _nonempty_string_list(value: object, label: str) -> tuple[str, ...]:
    """Return a non-empty exact string list with stable de-duplication."""
    if not isinstance(value, list) or not value:
        raise FleetTrustError(f"{label} must be a non-empty string list")
    result: list[str] = []
    for item in value:
        text = require_nonempty_string(item, label)
        if text not in result:
            result.append(text)
    return tuple(result)


def parse_trust_config(raw: bytes, path: Path) -> dict[str, PeerTrust]:
    """Parse a strict version-one operator trust configuration.

    Parameters
    ----------
    raw : bytes
        Captured trust-config bytes.
    path : Path
        Config path used to resolve relative certificate paths.

    Returns
    -------
    dict[str, PeerTrust]
        Validated peer entries keyed by Fleet peer id.

    Raises
    ------
    FleetTrustError
        If the schema version, fields, or exact JSON types are invalid.
    """
    document = parse_json_object(raw, "trust config")
    unknown = set(document) - {"version", "peers"}
    if unknown:
        raise FleetTrustError(f"trust config has unknown fields: {', '.join(sorted(unknown))}")
    version = document.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version != TRUST_CONFIG_VERSION:
        raise FleetTrustError(f"unsupported trust config version: {version!r}")
    raw_peers = document.get("peers")
    if not isinstance(raw_peers, dict) or not raw_peers:
        raise FleetTrustError("trust config must have a non-empty 'peers' mapping")
    peers: dict[str, PeerTrust] = {}
    for raw_peer_id, raw_entry in raw_peers.items():
        peer_id = require_nonempty_string(raw_peer_id, "trust config peer id")
        if not isinstance(raw_entry, dict):
            raise FleetTrustError(f"peer {peer_id!r} entry must be an object")
        entry = cast("dict[str, object]", raw_entry)
        unknown_entry = set(entry) - _ALLOWED_PEER_FIELDS
        if unknown_entry:
            raise FleetTrustError(
                f"peer {peer_id!r} has unknown fields: {', '.join(sorted(unknown_entry))}"
            )
        missing = sorted(_REQUIRED_PEER_FIELDS - set(entry))
        if missing:
            raise FleetTrustError(f"peer {peer_id!r} missing fields: {', '.join(missing)}")
        revoked = entry.get("revoked", False)
        if not isinstance(revoked, bool):
            raise FleetTrustError(f"peer {peer_id!r} revoked must be a boolean")
        certfiles: list[str] = []
        for configured_path in _nonempty_string_list(
            entry["certfiles"], f"peer {peer_id!r} certfiles"
        ):
            certfile = Path(configured_path).expanduser()
            if not certfile.is_absolute():
                certfile = path.parent / certfile
            certfiles.append(str(certfile))
        peers[peer_id] = PeerTrust(
            domain_id=require_nonempty_string(entry["domain_id"], f"peer {peer_id!r} domain_id"),
            namespace=require_nonempty_string(entry["namespace"], f"peer {peer_id!r} namespace"),
            signing_key_ids=_nonempty_string_list(
                entry["signing_key_ids"], f"peer {peer_id!r} signing_key_ids"
            ),
            certfiles=tuple(certfiles),
            revoked=revoked,
        )
    return peers
