# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub partition-drill phase receipts
"""Build the four live partition-drill receipts from captured surfaces."""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from dependency_evidence_io import read_document
    from partition_drill_contract import (
        _claim_tasks,
        _config_digest,
        _exact_int,
        _expected_names,
        _finite,
        _mapping,
        _metadata,
        _normalise_observed,
        _normalise_status,
        _semantic_view,
        _sequence,
        _validate_claimed_output,
        _validate_denied_output,
        _validate_released_output,
    )
    from partition_drill_io import PartitionEvidenceError
else:
    from dependency_evidence_io import read_document
    from partition_drill_contract import (
        _claim_tasks,
        _config_digest,
        _exact_int,
        _expected_names,
        _finite,
        _mapping,
        _metadata,
        _normalise_observed,
        _normalise_status,
        _semantic_view,
        _sequence,
        _validate_claimed_output,
        _validate_denied_output,
        _validate_released_output,
    )
    from partition_drill_io import PartitionEvidenceError


def _baseline(args: argparse.Namespace) -> dict[str, object]:
    receipt = _metadata(args, "baseline")
    run_id = str(receipt["run_id"])
    namespace = str(receipt["namespace"])
    peer_hub = str(receipt["peer_hub_id"])
    tasks = _claim_tasks(run_id)
    edge_name, peer_name = _expected_names(namespace)
    peer_output = _validate_claimed_output(
        args.peer_claim_output, tasks["contest"], "peer contest claim"
    )
    denial_output = _validate_denied_output(
        args.edge_denial_output,
        task_id=tasks["baseline_denial"],
        namespace=namespace,
        label="baseline edge probe",
    )
    status = _normalise_status(read_document(args.status), peer_id=peer_hub, success=True)
    observed = _normalise_observed(read_document(args.observed), peer_id=peer_hub, status=status)
    expected_task = {
        "task_id": tasks["contest"],
        "status": "claimed",
        "title": "",
        "claimed_by": peer_name,
        "claim_hub": peer_hub,
    }
    if observed["tasks"] != [expected_task] or observed["progress_notes"] != 0:
        raise PartitionEvidenceError("baseline view is not the isolated peer contest")
    receipt.update(
        {
            "config_sha256": _config_digest(args.config, args.state_dir, peer_hub),
            "edge_name": edge_name,
            "peer_name": peer_name,
            "tasks": tasks,
            "peer_claim": {"exit_code": 0, "output": peer_output},
            "edge_probe": {"exit_code": 1, "outcome": "partitioned", "output": denial_output},
            "sync": status,
            "observed": observed,
        }
    )
    return receipt


def _timeline(document: Mapping[str, object], task_id: str, peer_name: str) -> dict[str, object]:
    if document.get("kind") != "task_timeline":
        raise PartitionEvidenceError("peer release evidence is not a task timeline")
    records = _sequence(document.get("records"), "peer timeline records")
    if len(records) != 2:
        raise PartitionEvidenceError("peer timeline must contain exactly claim then release")
    claim = _mapping(records[0], "peer timeline claim")
    release = _mapping(records[1], "peer timeline release")
    if claim.get("kind") != "claim" or release.get("kind") != "release":
        raise PartitionEvidenceError("peer timeline is not claim then release")
    if claim.get("task_id") != task_id or release.get("task_id") != task_id:
        raise PartitionEvidenceError("peer timeline task id mismatch")
    if claim.get("owner") != peer_name:
        raise PartitionEvidenceError("peer timeline claimant mismatch")
    claim_seq = _exact_int(claim.get("seq"), "peer claim seq", minimum=1)
    release_seq = _exact_int(release.get("seq"), "peer release seq", minimum=1)
    claim_ts = _finite(claim.get("ts"), "peer claim timestamp")
    release_ts = _finite(release.get("ts"), "peer release timestamp")
    if claim_seq >= release_seq or claim_ts > release_ts:
        raise PartitionEvidenceError("peer release does not follow its claim")
    return {
        "claim_seq": claim_seq,
        "release_seq": release_seq,
        "claim_ts": claim_ts,
        "release_ts": release_ts,
    }


def _peer_release(args: argparse.Namespace) -> dict[str, object]:
    receipt = _metadata(args, "peer-release")
    run_id = str(receipt["run_id"])
    namespace = str(receipt["namespace"])
    tasks = _claim_tasks(run_id)
    _edge_name, peer_name = _expected_names(namespace)
    release_output = _validate_released_output(
        args.release_output, tasks["contest"], "peer release"
    )
    receipt.update(
        {
            "peer_name": peer_name,
            "tasks": tasks,
            "release": {"exit_code": 0, "output": release_output},
            "timeline": _timeline(read_document(args.timeline), tasks["contest"], peer_name),
        }
    )
    return receipt


def _partition(args: argparse.Namespace) -> dict[str, object]:
    receipt = _metadata(args, "partition")
    run_id = str(receipt["run_id"])
    namespace = str(receipt["namespace"])
    peer_hub = str(receipt["peer_hub_id"])
    tasks = _claim_tasks(run_id)
    edge_name, peer_name = _expected_names(namespace)
    denial_output = _validate_denied_output(
        args.edge_denial_output,
        task_id=tasks["partition_denial"],
        namespace=namespace,
        label="partition edge probe",
    )
    status = _normalise_status(read_document(args.status), peer_id=peer_hub, success=False)
    observed = _normalise_observed(read_document(args.observed), peer_id=peer_hub, status=status)
    receipt.update(
        {
            "config_sha256": _config_digest(args.config, args.state_dir, peer_hub),
            "edge_name": edge_name,
            "peer_name": peer_name,
            "tasks": tasks,
            "edge_probe": {"exit_code": 1, "outcome": "partitioned", "output": denial_output},
            "sync": status,
            "observed": observed,
        }
    )
    return receipt


def _heal(args: argparse.Namespace) -> dict[str, object]:
    receipt = _metadata(args, "heal")
    run_id = str(receipt["run_id"])
    namespace = str(receipt["namespace"])
    peer_hub = str(receipt["peer_hub_id"])
    tasks = _claim_tasks(run_id)
    edge_name, peer_name = _expected_names(namespace)
    grant_output = _validate_claimed_output(args.edge_grant_output, tasks["heal_grant"], "heal")
    release_output = _validate_released_output(
        args.edge_release_output, tasks["heal_grant"], "heal probe release"
    )
    status = _normalise_status(read_document(args.status), peer_id=peer_hub, success=True)
    observed = _normalise_observed(read_document(args.observed), peer_id=peer_hub, status=status)
    settled_status = _normalise_status(
        read_document(args.settled_status), peer_id=peer_hub, success=True
    )
    settled_observed = _normalise_observed(
        read_document(args.settled_observed), peer_id=peer_hub, status=settled_status
    )
    status_peer = _mapping(status["peer"], "heal status peer")
    settled_peer = _mapping(settled_status["peer"], "settled status peer")
    if status_peer.get("cursor") != settled_peer.get("cursor"):
        raise PartitionEvidenceError("second healed sync changed the cursor")
    if _semantic_view(observed) != _semantic_view(settled_observed):
        raise PartitionEvidenceError("second healed render is not semantically idempotent")
    if any(
        _mapping(row, "healed task").get("task_id") == tasks["contest"]
        for row in _sequence(observed["tasks"], "healed tasks")
    ):
        raise PartitionEvidenceError("healed view still carries the released peer contest")
    receipt.update(
        {
            "config_sha256": _config_digest(args.config, args.state_dir, peer_hub),
            "edge_name": edge_name,
            "peer_name": peer_name,
            "tasks": tasks,
            "edge_probe": {"exit_code": 0, "outcome": "granted", "output": grant_output},
            "edge_release": {"exit_code": 0, "output": release_output},
            "sync": status,
            "observed": observed,
            "settled_sync": settled_status,
            "settled_observed": settled_observed,
        }
    )
    return receipt


def build_phase_evidence(action: str, args: argparse.Namespace) -> dict[str, object]:
    """Build one validated live phase receipt.

    Parameters
    ----------
    action : str
        One of ``baseline``, ``peer-release``, ``partition``, or ``heal``.
    args : argparse.Namespace
        Parsed evidence paths and expected drill metadata.

    Returns
    -------
    dict[str, object]
        Strict-JSON-shaped phase receipt.

    Raises
    ------
    PartitionEvidenceError
        If the action is unknown or evidence is insufficient.
    """
    builders = {
        "baseline": _baseline,
        "peer-release": _peer_release,
        "partition": _partition,
        "heal": _heal,
    }
    builder = builders.get(action)
    if builder is None:
        raise PartitionEvidenceError(f"unknown partition evidence action: {action}")
    return builder(args)
