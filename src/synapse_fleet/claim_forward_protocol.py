# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict claim-forward protocol validation
"""Canonicalise requests and validate deep owner-result snapshots."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, cast

from synapse_channel.core.multihub_claim_wire import (
    ClaimForwardRequest,
    ClaimForwardResult,
    ClaimWireError,
    encode_claim_forward_request,
)

MAX_FORWARD_JSON_DEPTH = 64
"""Maximum nesting depth of a complete forwarded request or owner verdict."""

MAX_FORWARD_JSON_MEMBERS = 4096
"""Maximum aggregate object fields and array items in one protocol tree."""

MAX_FORWARD_JSON_BYTES = 1_048_576
"""Maximum canonical bytes in one complete forwarded request or owner verdict."""


class ClaimForwardProtocolError(RuntimeError):
    """A request or owner verdict cannot safely participate in forwarding."""


@dataclass(frozen=True)
class FingerprintedRequest:
    """Immutable JSON snapshot and SHA-256 identity of one exact request.

    Parameters
    ----------
    digest : bytes
        SHA-256 of canonical request JSON.
    request : ClaimForwardRequest
        Deep JSON snapshot forwarded to the owner.
    identity : tuple[str, str, str]
        Namespace, task id, and claimant used for explicit invalidation.
    """

    digest: bytes
    request: ClaimForwardRequest
    identity: tuple[str, str, str]


def _require_json_tree(value: object, label: str) -> None:
    """Reject non-JSON, cyclic, non-finite, or structurally unbounded trees."""
    stack: list[tuple[object, int, bool]] = [(value, 0, False)]
    active_containers: set[int] = set()
    member_count = 0
    while stack:
        current, depth, leaving = stack.pop()
        if leaving:
            active_containers.remove(id(current))
            continue
        if depth > MAX_FORWARD_JSON_DEPTH:
            raise ClaimForwardProtocolError(
                f"{label} exceeds the {MAX_FORWARD_JSON_DEPTH}-level JSON depth bound"
            )
        if current is None or isinstance(current, (str, bool, int)):
            continue
        if isinstance(current, float):
            if math.isfinite(current):
                continue
            raise ClaimForwardProtocolError(f"{label} must contain finite JSON data")
        if isinstance(current, Mapping):
            marker = id(current)
            if marker in active_containers:
                raise ClaimForwardProtocolError(f"{label} must contain finite JSON data")
            if any(not isinstance(key, str) for key in current):
                raise ClaimForwardProtocolError(f"{label} JSON object keys must all be strings")
            member_count += len(current)
            if member_count > MAX_FORWARD_JSON_MEMBERS:
                raise ClaimForwardProtocolError(
                    f"{label} exceeds the {MAX_FORWARD_JSON_MEMBERS}-member JSON bound"
                )
            active_containers.add(marker)
            stack.append((current, depth, True))
            stack.extend((item, depth + 1, False) for item in current.values())
            continue
        if isinstance(current, list):
            marker = id(current)
            if marker in active_containers:
                raise ClaimForwardProtocolError(f"{label} must contain finite JSON data")
            member_count += len(current)
            if member_count > MAX_FORWARD_JSON_MEMBERS:
                raise ClaimForwardProtocolError(
                    f"{label} exceeds the {MAX_FORWARD_JSON_MEMBERS}-member JSON bound"
                )
            active_containers.add(marker)
            stack.append((current, depth, True))
            stack.extend((item, depth + 1, False) for item in current)
            continue
        raise ClaimForwardProtocolError(f"{label} must contain finite JSON data")


def _canonical_json(value: object, label: str) -> tuple[bytes, object]:
    """Return strict canonical JSON and its detached decoded snapshot."""
    _require_json_tree(value, label)
    try:
        canonical = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        if len(canonical) > MAX_FORWARD_JSON_BYTES:
            raise ClaimForwardProtocolError(
                f"{label} exceeds the {MAX_FORWARD_JSON_BYTES}-byte JSON bound"
            )
        return canonical, json.loads(canonical)
    except ClaimForwardProtocolError:
        raise
    except (TypeError, ValueError, OverflowError, RecursionError, json.JSONDecodeError):
        raise ClaimForwardProtocolError(f"{label} must contain finite JSON data") from None


def fingerprint_request(request: ClaimForwardRequest) -> FingerprintedRequest:
    """Deep-snapshot and fingerprint every request field canonically.

    Parameters
    ----------
    request : ClaimForwardRequest
        Candidate request including its complete claim body.

    Returns
    -------
    FingerprintedRequest
        Stable request snapshot and exact-body digest.

    Raises
    ------
    ClaimForwardProtocolError
        If identifiers or the claim body are not finite JSON data.
    """
    try:
        encoded = encode_claim_forward_request(request)
    except (ClaimWireError, TypeError, ValueError):
        raise ClaimForwardProtocolError(
            "claim forward request must contain non-empty identifiers and finite JSON data"
        ) from None
    canonical, snapshot_raw = _canonical_json(encoded, "claim forward request")
    snapshot = cast("dict[str, Any]", snapshot_raw)
    stable = ClaimForwardRequest(
        namespace=cast("str", snapshot["namespace"]),
        claimant=cast("str", snapshot["claimant"]),
        task_id=cast("str", snapshot["task_id"]),
        claim=cast("dict[str, Any]", snapshot["claim"]),
    )
    return FingerprintedRequest(
        digest=hashlib.sha256(canonical).digest(),
        request=stable,
        identity=(stable.namespace, stable.task_id, stable.claimant),
    )


def _snapshot_owner_result(result: ClaimForwardResult) -> ClaimForwardResult:
    """Return a strict detached JSON snapshot of one owner verdict."""
    if not isinstance(result.granted, bool):
        raise ClaimForwardProtocolError("owner verdict must be a boolean")
    identifiers = (result.task_id, result.namespace, result.owner_hub_id)
    if any(not isinstance(value, str) or not value.strip() for value in identifiers):
        raise ClaimForwardProtocolError("owner verdict has an invalid identifier")
    if not isinstance(result.detail, str):
        raise ClaimForwardProtocolError("owner verdict detail must be a string")
    if result.grant is not None and not isinstance(result.grant, Mapping):
        raise ClaimForwardProtocolError("owner verdict grant must be a JSON object or null")
    _, snapshot_raw = _canonical_json(
        {
            "granted": result.granted,
            "task_id": result.task_id,
            "namespace": result.namespace,
            "owner_hub_id": result.owner_hub_id,
            "detail": result.detail,
            "grant": result.grant,
        },
        "owner verdict",
    )
    snapshot = cast("dict[str, Any]", snapshot_raw)
    grant = snapshot["grant"]
    return ClaimForwardResult(
        granted=cast("bool", snapshot["granted"]),
        task_id=cast("str", snapshot["task_id"]),
        namespace=cast("str", snapshot["namespace"]),
        owner_hub_id=cast("str", snapshot["owner_hub_id"]),
        detail=cast("str", snapshot["detail"]),
        grant=None if grant is None else cast("dict[str, Any]", grant),
    )


def validate_owner_result(
    request: ClaimForwardRequest,
    result: ClaimForwardResult,
    *,
    now: float,
    expected_owner_hub_id: str | None,
) -> tuple[ClaimForwardResult, float | None]:
    """Return a correlated owner snapshot and its live lease expiry.

    Parameters
    ----------
    request : ClaimForwardRequest
        Exact request sent to the owner.
    result : ClaimForwardResult
        Owner verdict to validate and detach.
    now : float
        Current UNIX time.
    expected_owner_hub_id : str | None
        Configured owner identity, or ``None`` when no stronger route assertion
        is available.

    Returns
    -------
    tuple[ClaimForwardResult, float | None]
        Detached strict verdict and future lease expiry for a grant, or
        ``None`` expiry for an authoritative denial.

    Raises
    ------
    ClaimForwardProtocolError
        If correlation, JSON shape, owner identity, grant owner/task, or lease
        expiry is malformed or mismatched.
    """
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        raise ClaimForwardProtocolError("forwarding clock must be finite")
    snapshot = _snapshot_owner_result(result)
    if snapshot.task_id != request.task_id or snapshot.namespace != request.namespace:
        raise ClaimForwardProtocolError("owner verdict does not match the forwarded request")
    if expected_owner_hub_id is not None and snapshot.owner_hub_id != expected_owner_hub_id:
        raise ClaimForwardProtocolError("owner verdict came from an unexpected hub")
    if not snapshot.granted:
        if snapshot.grant is not None:
            raise ClaimForwardProtocolError("denied owner verdict must not contain grant fields")
        return snapshot, None
    if snapshot.grant is None:
        raise ClaimForwardProtocolError("granted owner verdict has no grant fields")
    grant = snapshot.grant
    if grant.get("task_id") != request.task_id or grant.get("owner") != request.claimant:
        raise ClaimForwardProtocolError("grant fields do not match the forwarded request")
    raw_expiry = grant.get("lease_expires_at")
    if (
        isinstance(raw_expiry, bool)
        or not isinstance(raw_expiry, (int, float))
        or not math.isfinite(raw_expiry)
        or raw_expiry <= now
    ):
        raise ClaimForwardProtocolError("granted lease expiry must be finite and in the future")
    return snapshot, float(raw_expiry)
