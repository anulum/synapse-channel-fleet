# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
"""Write down which node may decide, and refuse a restored older snapshot.

A synchronised record is not authority. The fence epoch lives outside the
snapshot. Only a snapshot whose epoch equals that fence can decide, and only
inside the operation's partition and offline rule.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

SQLITE_MAX_EPOCH = 2**63 - 1
OWNER_HUB = "owner_hub"
LOCAL_NODE = "local_node"
PARTITION_STOP = "stop"
PARTITION_LOCAL = "local_predelegated"
PARTITION_OPERATOR = "operator"


@dataclass(frozen=True, slots=True)
class OperationProfile:
    """One operation class and the decisions written down for it.

    Attributes
    ----------
    operation : str
        Stable operation name.
    deciding_node : str
        ``owner_hub`` or ``local_node``.
    partition : str
        ``stop``, ``local_predelegated``, or ``operator``.
    offline_allowed : bool
        Whether the operation may proceed with no network.
    """

    operation: str
    deciding_node: str
    partition: str
    offline_allowed: bool


@dataclass(frozen=True, slots=True)
class AuthorityDecision:
    """Result of comparing a snapshot epoch with the external fence.

    Attributes
    ----------
    operation : str
        The written profile name that was applied.
    deciding_node : str
        The node the applied profile names as the decider.
    may_decide : bool
        Whether this snapshot may act as authority for the operation.
    reason : str
        Machine-readable cause.
    snapshot_epoch : int
        The epoch stored in the snapshot.
    fence_epoch : int
        The fence epoch kept outside the snapshot, compared with it.
    """

    operation: str
    deciding_node: str
    may_decide: bool
    reason: str
    snapshot_epoch: int
    fence_epoch: int


PROFILES: Mapping[str, OperationProfile] = MappingProxyType(
    {
        "claim": OperationProfile("claim", OWNER_HUB, PARTITION_STOP, False),
        "release": OperationProfile("release", OWNER_HUB, PARTITION_STOP, False),
        "journal_verify": OperationProfile(
            "journal_verify",
            LOCAL_NODE,
            PARTITION_LOCAL,
            True,
        ),
        "spend_reserve": OperationProfile(
            "spend_reserve",
            OWNER_HUB,
            PARTITION_OPERATOR,
            False,
        ),
    }
)


def _epoch(value: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= SQLITE_MAX_EPOCH:
        raise ValueError(f"{label} must be an integer within the supported range")
    return value


def decide_authority(
    operation: str,
    *,
    snapshot_epoch: int,
    fence_epoch: int,
    partitioned: bool = False,
    offline: bool = False,
) -> AuthorityDecision:
    """Decide whether this snapshot may still act for one operation.

    Parameters
    ----------
    operation : str
        A written profile name.
    snapshot_epoch : int
        Epoch stored in the snapshot.
    fence_epoch : int
        Fence epoch kept outside the snapshot.
    partitioned : bool, default=False
        Whether the hub currently observes a network partition. Ignored when the
        epochs disagree.
    offline : bool, default=False
        Whether the hub is currently offline. Ignored when the epochs disagree.

    Returns
    -------
    AuthorityDecision
        ``may_decide`` is true only for the current fence epoch inside the
        profile's partition and offline rule.

    Raises
    ------
    ValueError
        The operation is unknown or an epoch is not a supported integer.
    """
    if operation not in PROFILES:
        raise ValueError(f"unknown authority profile {operation!r}")
    if not isinstance(partitioned, bool) or not isinstance(offline, bool):
        raise ValueError("partition and offline observations must be booleans")
    profile = PROFILES[operation]
    snapshot = _epoch(snapshot_epoch, "snapshot_epoch")
    fence = _epoch(fence_epoch, "fence_epoch")
    reason = "current_epoch"
    allowed = True
    if snapshot < fence:
        allowed, reason = False, "restored_backup"
    elif snapshot > fence:
        allowed, reason = False, "unissued_epoch"
    elif partitioned and profile.partition == PARTITION_STOP:
        allowed, reason = False, "partition_stop"
    elif partitioned and profile.partition == PARTITION_OPERATOR:
        allowed, reason = False, "operator_required"
    elif offline and not profile.offline_allowed:
        allowed, reason = False, "offline_refused"
    return AuthorityDecision(
        profile.operation,
        profile.deciding_node,
        allowed,
        reason,
        snapshot,
        fence,
    )


def decision_to_json(decision: AuthorityDecision) -> dict[str, object]:
    """Return the decision and the written profile fields."""
    profile = PROFILES[decision.operation]
    return {
        "operation": decision.operation,
        "deciding_node": decision.deciding_node,
        "partition": profile.partition,
        "offline_allowed": profile.offline_allowed,
        "may_decide": decision.may_decide,
        "reason": decision.reason,
        "snapshot_epoch": decision.snapshot_epoch,
        "fence_epoch": decision.fence_epoch,
    }


def render_decision(decision: AuthorityDecision) -> str:
    """Render one decision without treating the snapshot as a witness."""
    profile = PROFILES[decision.operation]
    verdict = "may decide" if decision.may_decide else "refused"
    return "\n".join(
        [
            f"Authority profile: {decision.operation}",
            f"Deciding node: {decision.deciding_node}",
            f"Partition: {profile.partition}",
            f"Offline allowed: {'yes' if profile.offline_allowed else 'no'}",
            f"Snapshot epoch: {decision.snapshot_epoch}",
            f"Fence epoch: {decision.fence_epoch}",
            f"Verdict: {verdict} ({decision.reason})",
        ]
    )


def run_authority_command(args: argparse.Namespace) -> int:
    """Run the authority command and return a process status.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``--operation``, epochs, and network flags.

    Returns
    -------
    int
        Zero when the snapshot may decide, one when it is refused, two when
        the arguments do not name a written profile or a supported epoch.
    """
    try:
        decision = decide_authority(
            args.operation,
            snapshot_epoch=args.snapshot_epoch,
            fence_epoch=args.fence_epoch,
            partitioned=args.partitioned,
            offline=args.offline,
        )
    except ValueError as exc:
        print(f"error: {exc}")
        return 2
    if args.json:
        print(json.dumps(decision_to_json(decision), sort_keys=True))
    else:
        print(render_decision(decision))
    return 0 if decision.may_decide else 1
