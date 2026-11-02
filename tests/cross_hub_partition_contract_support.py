# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — deterministic cross-hub partition receipt fixtures
"""Build valid phase inputs through the shipped evidence CLI."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from cross_hub_partition_imports import main
from cross_hub_partition_test_support import (
    EDGE_HUB,
    NAMESPACE,
    PEER_HUB,
    RUN_ID,
    write_config,
)
from synapse_fleet.observed_view import ADVISORY_NOTICE


@dataclass(frozen=True, slots=True)
class BaselineCase:
    """Files and CLI arguments for one valid baseline receipt."""

    arguments: list[str]
    output: Path
    config: Path
    state_dir: Path
    status: Path
    observed: Path
    peer_claim: Path
    edge_denial: Path


@dataclass(frozen=True, slots=True)
class PartitionCase:
    """Files and CLI arguments for one valid partition receipt."""

    arguments: list[str]
    output: Path
    status: Path
    observed: Path
    edge_denial: Path


@dataclass(frozen=True, slots=True)
class HealCase:
    """Files and CLI arguments for one valid heal receipt."""

    arguments: list[str]
    output: Path
    status: Path
    observed: Path
    settled_status: Path
    settled_observed: Path
    edge_grant: Path
    edge_release: Path


def write_json(tmp_path: Path, name: str, document: object) -> Path:
    """Write one mutable test-only JSON input."""
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def write_text(tmp_path: Path, name: str, content: str) -> Path:
    """Write one mutable test-only command capture."""
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


def status_document(
    *, cursor: int, failures: int, error: str | None, caught_up: bool, last_success: float | None
) -> dict[str, object]:
    """Return a single-peer Fleet status document."""
    return {
        "local_id": "fleet-cross-hub-partition-test",
        "written_at": 20.0 + cursor + failures,
        "peers": [
            {
                "peer_id": PEER_HUB,
                "cursor": cursor,
                "last_success_at": last_success,
                "consecutive_failures": failures,
                "last_error": error,
                "caught_up": caught_up,
            }
        ],
    }


def observed_document(
    *,
    cursor: int,
    failures: int,
    last_success: float | None,
    contested: bool,
) -> dict[str, object]:
    """Return a single-peer advisory observed-state document."""
    tasks: list[dict[str, object]] = []
    if contested:
        tasks.append(
            {
                "task_id": f"{RUN_ID}.contest",
                "status": "claimed",
                "title": "",
                "claimed_by": f"{NAMESPACE}/peer",
                "claim_hub": PEER_HUB,
            }
        )
    return {
        "advisory": ADVISORY_NOTICE,
        "generated_at": 30.0 + cursor + failures,
        "peers": [
            {
                "peer_id": PEER_HUB,
                "cursor": cursor,
                "events": cursor,
                "last_success_at": last_success,
                "consecutive_failures": failures,
            }
        ],
        "tasks": tasks,
        "progress_notes": 0,
    }


def common_args(host_label: str, output: Path) -> list[str]:
    """Return the metadata arguments shared by live phases."""
    return [
        "--run-id",
        RUN_ID,
        "--namespace",
        NAMESPACE,
        "--edge-hub",
        EDGE_HUB,
        "--peer-hub",
        PEER_HUB,
        "--host-label",
        host_label,
        "--out",
        str(output),
    ]


def edge_args(
    *,
    config: Path,
    state_dir: Path,
    status: Path,
    observed: Path,
    output: Path,
) -> list[str]:
    """Return arguments shared by the three edge-host phases."""
    return [
        *common_args("edge-test-host", output),
        "--config",
        str(config),
        "--state-dir",
        str(state_dir),
        "--status",
        str(status),
        "--observed",
        str(observed),
    ]


def baseline_case(tmp_path: Path) -> BaselineCase:
    """Create a complete valid baseline input set without running it."""
    state_dir = tmp_path / "state"
    config = write_config(tmp_path, state_dir=state_dir, peer_uri="ws://127.0.0.1:60001")
    peer_claim = write_text(
        tmp_path,
        "peer-claim.txt",
        f"claimed '{RUN_ID}.contest' on branch main (base main, auto-release on manual)\n",
    )
    edge_denial = write_text(
        tmp_path,
        "baseline-denial.txt",
        f"claim denied for '{RUN_ID}.baseline-denial': claim refused: this hub does not own "
        f"namespace '{NAMESPACE}' (partitioned)\n",
    )
    status = write_json(
        tmp_path,
        "baseline-status.json",
        status_document(cursor=1, failures=0, error=None, caught_up=True, last_success=21.0),
    )
    observed = write_json(
        tmp_path,
        "baseline-observed.json",
        observed_document(cursor=1, failures=0, last_success=21.0, contested=True),
    )
    output = tmp_path / "baseline.json"
    arguments = [
        "baseline",
        *edge_args(
            config=config,
            state_dir=state_dir,
            status=status,
            observed=observed,
            output=output,
        ),
        "--peer-claim-output",
        str(peer_claim),
        "--edge-denial-output",
        str(edge_denial),
    ]
    return BaselineCase(
        arguments=arguments,
        output=output,
        config=config,
        state_dir=state_dir,
        status=status,
        observed=observed,
        peer_claim=peer_claim,
        edge_denial=edge_denial,
    )


def partition_case(tmp_path: Path, *, config: Path, state_dir: Path) -> PartitionCase:
    """Create a complete valid partition input set without running it."""
    edge_denial = write_text(
        tmp_path,
        "partition-denial.txt",
        f"claim denied for '{RUN_ID}.partition-denial': claim refused: this hub does not own "
        f"namespace '{NAMESPACE}' (partitioned)\n",
    )
    status = write_json(
        tmp_path,
        "partition-status.json",
        status_document(
            cursor=1,
            failures=1,
            error="MultiHubFetchError: peer unreachable",
            caught_up=False,
            last_success=None,
        ),
    )
    observed = write_json(
        tmp_path,
        "partition-observed.json",
        observed_document(cursor=1, failures=1, last_success=None, contested=True),
    )
    output = tmp_path / "partition.json"
    arguments = [
        "partition",
        *edge_args(
            config=config,
            state_dir=state_dir,
            status=status,
            observed=observed,
            output=output,
        ),
        "--edge-denial-output",
        str(edge_denial),
    ]
    return PartitionCase(
        arguments=arguments,
        output=output,
        status=status,
        observed=observed,
        edge_denial=edge_denial,
    )


def heal_case(tmp_path: Path, *, config: Path, state_dir: Path) -> HealCase:
    """Create a complete valid heal input set without running it."""
    edge_grant = write_text(
        tmp_path,
        "heal-grant.txt",
        f"claimed '{RUN_ID}.heal-grant' on branch main (base main, auto-release on manual)\n",
    )
    edge_release = write_text(tmp_path, "heal-release.txt", f"released '{RUN_ID}.heal-grant'\n")
    status = write_json(
        tmp_path,
        "heal-status.json",
        status_document(cursor=2, failures=0, error=None, caught_up=True, last_success=22.0),
    )
    observed = write_json(
        tmp_path,
        "heal-observed.json",
        observed_document(cursor=2, failures=0, last_success=22.0, contested=False),
    )
    settled_status = write_json(
        tmp_path,
        "settled-status.json",
        status_document(cursor=2, failures=0, error=None, caught_up=True, last_success=23.0),
    )
    settled_observed = write_json(
        tmp_path,
        "settled-observed.json",
        observed_document(cursor=2, failures=0, last_success=23.0, contested=False),
    )
    output = tmp_path / "heal.json"
    arguments = [
        "heal",
        *edge_args(
            config=config,
            state_dir=state_dir,
            status=status,
            observed=observed,
            output=output,
        ),
        "--edge-grant-output",
        str(edge_grant),
        "--edge-release-output",
        str(edge_release),
        "--settled-status",
        str(settled_status),
        "--settled-observed",
        str(settled_observed),
    ]
    return HealCase(
        arguments=arguments,
        output=output,
        status=status,
        observed=observed,
        settled_status=settled_status,
        settled_observed=settled_observed,
        edge_grant=edge_grant,
        edge_release=edge_release,
    )


def valid_receipts(tmp_path: Path) -> dict[str, Path]:
    """Run all four live builders over deterministic evidence fixtures."""
    baseline_input = baseline_case(tmp_path)
    assert main(baseline_input.arguments) == 0

    release_output = write_text(tmp_path, "peer-release.txt", f"released '{RUN_ID}.contest'\n")
    timeline = write_json(
        tmp_path,
        "peer-timeline.json",
        {
            "kind": "task_timeline",
            "records": [
                {
                    "kind": "claim",
                    "task_id": f"{RUN_ID}.contest",
                    "owner": f"{NAMESPACE}/peer",
                    "seq": 1,
                    "ts": 1.0,
                },
                {
                    "kind": "release",
                    "task_id": f"{RUN_ID}.contest",
                    "seq": 2,
                    "ts": 2.0,
                },
            ],
        },
    )
    peer_release = tmp_path / "peer-release.json"
    assert (
        main(
            [
                "peer-release",
                *common_args("peer-test-host", peer_release),
                "--release-output",
                str(release_output),
                "--timeline",
                str(timeline),
            ]
        )
        == 0
    )

    partition_input = partition_case(
        tmp_path,
        config=baseline_input.config,
        state_dir=baseline_input.state_dir,
    )
    assert main(partition_input.arguments) == 0

    heal_input = heal_case(
        tmp_path,
        config=baseline_input.config,
        state_dir=baseline_input.state_dir,
    )
    assert main(heal_input.arguments) == 0
    return {
        "baseline": baseline_input.output,
        "peer-release": peer_release,
        "partition": partition_input.output,
        "heal": heal_input.output,
    }


def offline_args(receipts: dict[str, Path], output: Path) -> list[str]:
    """Return the exact offline-verifier argument set for four receipts."""
    return [
        "offline",
        "--baseline",
        str(receipts["baseline"]),
        "--peer-release",
        str(receipts["peer-release"]),
        "--partition",
        str(receipts["partition"]),
        "--heal",
        str(receipts["heal"]),
        "--clock-skew",
        f"{EDGE_HUB}=0",
        "--clock-skew",
        f"{PEER_HUB}=0",
        "--out",
        str(output),
    ]
