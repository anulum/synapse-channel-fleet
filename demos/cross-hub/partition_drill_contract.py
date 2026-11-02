# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub partition-drill receipt contract
"""Normalise one partition phase against its strict evidence boundary."""

from __future__ import annotations

import argparse
import math
import re
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, cast

from synapse_channel import __version__ as CORE_VERSION

from synapse_fleet import __version__ as FLEET_VERSION
from synapse_fleet.fleet_config import load_fleet_config
from synapse_fleet.observed_view import ADVISORY_NOTICE

if TYPE_CHECKING:
    from partition_drill_io import PartitionEvidenceError, read_output, sha256_file
else:
    from partition_drill_io import PartitionEvidenceError, read_output, sha256_file

SCHEMA_VERSION = 1
"""Version of partition phase receipts and the offline verdict."""

_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_CLAIMED = re.compile(
    r"claimed '(?P<task>[^']+)' on branch (?P<branch>\S+) "
    r"\(base (?P<base>\S+), auto-release on manual\)"
)


def _mapping(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise PartitionEvidenceError(f"{label} must be an object")
    return cast("Mapping[str, object]", value)


def _sequence(value: object, label: str) -> Sequence[object]:
    if not isinstance(value, list):
        raise PartitionEvidenceError(f"{label} must be a list")
    return cast("Sequence[object]", value)


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PartitionEvidenceError(f"{label} must be a non-empty string")
    return value.strip()


def _identifier(value: object, label: str, *, maximum: int = 64) -> str:
    rendered = _text(value, label)
    if len(rendered) > maximum or _IDENTIFIER.fullmatch(rendered) is None:
        raise PartitionEvidenceError(f"{label} must be a safe identifier")
    return rendered


def _exact_int(value: object, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise PartitionEvidenceError(f"{label} must be an integer >= {minimum}")
    return value


def _finite(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PartitionEvidenceError(f"{label} must be a finite number")
    rendered = float(value)
    if not math.isfinite(rendered):
        raise PartitionEvidenceError(f"{label} must be a finite number")
    return rendered


def _claim_tasks(run_id: str) -> dict[str, str]:
    return {
        "contest": f"{run_id}.contest",
        "baseline_denial": f"{run_id}.baseline-denial",
        "partition_denial": f"{run_id}.partition-denial",
        "heal_grant": f"{run_id}.heal-grant",
    }


def _expected_names(namespace: str) -> tuple[str, str]:
    return f"{namespace}/edge", f"{namespace}/peer"


def _validate_claimed_output(path: str, task_id: str, label: str) -> str:
    output = read_output(path)
    match = _CLAIMED.fullmatch(output)
    if match is None or match.group("task") != task_id:
        raise PartitionEvidenceError(f"{label} is not the exact granted git-claim output")
    return output


def _validate_denied_output(
    path: str,
    *,
    task_id: str,
    namespace: str,
    label: str,
) -> str:
    output = read_output(path)
    expected = (
        f"claim denied for '{task_id}': claim refused: this hub does not own "
        f"namespace '{namespace}' (partitioned)"
    )
    if output != expected:
        raise PartitionEvidenceError(f"{label} is not the exact partitioned refusal")
    return output


def _validate_released_output(path: str, task_id: str, label: str) -> str:
    output = read_output(path)
    if output != f"released '{task_id}'":
        raise PartitionEvidenceError(f"{label} is not the exact release output")
    return output


def _normalise_status(
    document: Mapping[str, object],
    *,
    peer_id: str,
    success: bool,
) -> dict[str, object]:
    local_id = _text(document.get("local_id"), "status local_id")
    written_at = _finite(document.get("written_at"), "status written_at")
    peers = _sequence(document.get("peers"), "status peers")
    if len(peers) != 1:
        raise PartitionEvidenceError("drill status must contain exactly one peer")
    peer = _mapping(peers[0], "status peer")
    if _text(peer.get("peer_id"), "status peer_id") != peer_id:
        raise PartitionEvidenceError("status peer_id does not match the drill peer")
    cursor = _exact_int(peer.get("cursor"), "status cursor")
    failures = _exact_int(peer.get("consecutive_failures"), "status failures")
    last_error_raw = peer.get("last_error")
    last_error = None if last_error_raw is None else _text(last_error_raw, "status last_error")
    caught_up = peer.get("caught_up")
    if not isinstance(caught_up, bool):
        raise PartitionEvidenceError("status caught_up must be boolean after a drill cycle")
    last_success_raw = peer.get("last_success_at")
    last_success = (
        None if last_success_raw is None else _finite(last_success_raw, "status last_success_at")
    )
    if success:
        if failures != 0 or last_error is not None or not caught_up or last_success is None:
            raise PartitionEvidenceError("successful drill sync is not clean and caught up")
    elif failures < 1 or last_error is None or caught_up:
        raise PartitionEvidenceError("partition sync did not record a fail-closed transport error")
    return {
        "local_id": local_id,
        "written_at": written_at,
        "peer": {
            "peer_id": peer_id,
            "cursor": cursor,
            "last_success_at": last_success,
            "consecutive_failures": failures,
            "last_error": last_error,
            "caught_up": caught_up,
        },
    }


def _normalise_observed(
    document: Mapping[str, object],
    *,
    peer_id: str,
    status: Mapping[str, object],
) -> dict[str, object]:
    if document.get("advisory") != ADVISORY_NOTICE:
        raise PartitionEvidenceError("observed view is missing the exact advisory boundary")
    generated_at = _finite(document.get("generated_at"), "observed generated_at")
    peers = _sequence(document.get("peers"), "observed peers")
    if len(peers) != 1:
        raise PartitionEvidenceError("drill observed view must contain exactly one peer")
    peer = _mapping(peers[0], "observed peer")
    if _text(peer.get("peer_id"), "observed peer_id") != peer_id:
        raise PartitionEvidenceError("observed peer_id does not match the drill peer")
    cursor = _exact_int(peer.get("cursor"), "observed cursor")
    events = _exact_int(peer.get("events"), "observed events")
    failures = _exact_int(peer.get("consecutive_failures"), "observed failures")
    last_success_raw = peer.get("last_success_at")
    last_success = (
        None if last_success_raw is None else _finite(last_success_raw, "observed last_success_at")
    )
    status_peer = _mapping(status.get("peer"), "normalised status peer")
    if cursor != status_peer.get("cursor") or failures != status_peer.get("consecutive_failures"):
        raise PartitionEvidenceError("observed peer cursor/failure state disagrees with status")
    if last_success != status_peer.get("last_success_at"):
        raise PartitionEvidenceError("observed last_success_at disagrees with status")
    tasks: list[dict[str, object]] = []
    for index, value in enumerate(_sequence(document.get("tasks"), "observed tasks")):
        row = _mapping(value, f"observed task {index}")
        claimed_by = row.get("claimed_by")
        claim_hub = row.get("claim_hub")
        if claimed_by is not None and not isinstance(claimed_by, str):
            raise PartitionEvidenceError(f"observed task {index} claimed_by is invalid")
        if claim_hub is not None and not isinstance(claim_hub, str):
            raise PartitionEvidenceError(f"observed task {index} claim_hub is invalid")
        tasks.append(
            {
                "task_id": _text(row.get("task_id"), f"observed task {index} task_id"),
                "status": _text(row.get("status"), f"observed task {index} status"),
                "title": str(row.get("title") or ""),
                "claimed_by": claimed_by,
                "claim_hub": claim_hub,
            }
        )
    progress_notes = _exact_int(document.get("progress_notes"), "observed progress_notes")
    return {
        "advisory": ADVISORY_NOTICE,
        "generated_at": generated_at,
        "peer": {
            "peer_id": peer_id,
            "cursor": cursor,
            "events": events,
            "last_success_at": last_success,
            "consecutive_failures": failures,
        },
        "tasks": tasks,
        "progress_notes": progress_notes,
    }


def _semantic_view(observed: Mapping[str, object]) -> dict[str, object]:
    peer = _mapping(observed.get("peer"), "receipt observed peer")
    return {
        "advisory": observed.get("advisory"),
        "peer": {
            "peer_id": peer.get("peer_id"),
            "cursor": peer.get("cursor"),
            "events": peer.get("events"),
        },
        "tasks": observed.get("tasks"),
        "progress_notes": observed.get("progress_notes"),
    }


def _config_digest(path: str, state_dir: str, peer_id: str) -> str:
    config = load_fleet_config(path)
    if len(config.peers) != 1 or config.peers[0].peer_id != peer_id:
        raise PartitionEvidenceError("drill config must contain exactly the named peer")
    if config.state_dir.resolve() != Path(state_dir).resolve():
        raise PartitionEvidenceError("drill state directory disagrees with Fleet config")
    return sha256_file(path)


def _metadata(args: argparse.Namespace, phase: str) -> dict[str, object]:
    run_id = _identifier(args.run_id, "run_id")
    namespace = _identifier(args.namespace, "namespace", maximum=48)
    edge_hub = _identifier(args.edge_hub, "edge_hub")
    peer_hub = _identifier(args.peer_hub, "peer_hub")
    if edge_hub == peer_hub:
        raise PartitionEvidenceError("edge and peer hub ids must differ")
    return {
        "schema_version": SCHEMA_VERSION,
        "phase": phase,
        "run_id": run_id,
        "namespace": namespace,
        "edge_hub_id": edge_hub,
        "peer_hub_id": peer_hub,
        "host_label": _text(args.host_label, "host_label"),
        "recorded_at": time.time(),
        "core_version": CORE_VERSION,
        "fleet_version": FLEET_VERSION,
    }
