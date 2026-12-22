# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real end-to-end cross-hub partition/heal ceremony
"""Exercise the shipped drill through two hubs and a stopped TCP link."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit

import pytest

from cross_hub_dependency_test_support import assert_release_commit, event_rows
from cross_hub_partition_test_support import (
    EDGE_HUB,
    NAMESPACE,
    PEER_HUB,
    ROOT,
    RUN_ID,
    SYNAPSE_BIN,
    TcpRelay,
    common_live_args,
    edge_args,
    free_port,
    git_repo,
    read_json,
    run_phase,
    running_edge_hub,
    running_peer_hub,
    write_config,
)
from hang_guard import HANG_GUARD_SECONDS
from multihub_serving_test_support import write_multihub_test_material


def _assert_success(result: subprocess.CompletedProcess[str], *, phase: str) -> None:
    assert result.returncode == 0, f"{phase}\nstdout={result.stdout}\nstderr={result.stderr}"


def test_real_partition_freezes_then_heals_deterministically(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove deny/freeze/heal through the public CLIs and a real TCP outage."""
    peer_db = tmp_path / "peer.db"
    edge_db = tmp_path / "edge.db"
    state_dir = tmp_path / "state"
    repo = git_repo(tmp_path)
    baseline_receipt = tmp_path / "baseline.json"
    peer_release_receipt = tmp_path / "peer-release.json"
    partition_receipt = tmp_path / "partition.json"
    heal_receipt = tmp_path / "heal.json"
    verdict_path = tmp_path / "verdict.json"

    relay_port = free_port()
    serving = write_multihub_test_material(
        tmp_path,
        hub_id=PEER_HUB,
        senders=(EDGE_HUB, "fleet-cross-hub-partition-test"),
    )
    monkeypatch.setenv("SSL_CERT_FILE", str(serving.server_certificate))
    with running_peer_hub(
        tmp_path,
        db_path=peer_db,
        advertised_host=f"127.0.0.1:{relay_port}",
        serving=serving,
    ) as peer_uri:
        peer_port = urlsplit(peer_uri).port
        assert peer_port is not None
        relay = TcpRelay(relay_port, peer_port, secure=True)
        relay.start()
        try:
            config = write_config(
                tmp_path,
                state_dir=state_dir,
                peer_uri=relay.uri,
                serving=serving,
            )
            with running_edge_hub(
                tmp_path,
                db_path=edge_db,
                peer_uri=relay.uri,
                watch_material=serving,
            ) as edge_uri:
                baseline = run_phase(
                    "baseline",
                    (
                        *edge_args(
                            edge_uri=edge_uri,
                            config=config,
                            state_dir=state_dir,
                            repo=repo,
                            host_label="edge-test-host",
                            output=baseline_receipt,
                        ),
                        "--peer-uri",
                        peer_uri,
                    ),
                )
                _assert_success(baseline, phase="baseline")

                relay.stop()
                peer_release = run_phase(
                    "peer-release",
                    (
                        *common_live_args(host_label="peer-test-host", output=peer_release_receipt),
                        "--peer-uri",
                        peer_uri,
                        "--peer-db",
                        str(peer_db),
                    ),
                )
                _assert_success(peer_release, phase="peer-release")

                partition = run_phase(
                    "partition",
                    edge_args(
                        edge_uri=edge_uri,
                        config=config,
                        state_dir=state_dir,
                        repo=repo,
                        host_label="edge-test-host",
                        output=partition_receipt,
                    ),
                )
                _assert_success(partition, phase="partition")

                relay.start()
                heal = run_phase(
                    "heal",
                    edge_args(
                        edge_uri=edge_uri,
                        config=config,
                        state_dir=state_dir,
                        repo=repo,
                        host_label="edge-test-host",
                        output=heal_receipt,
                    ),
                )
                _assert_success(heal, phase="heal")
        finally:
            relay.stop()

    offline = run_phase(
        "offline",
        (
            "--baseline",
            str(baseline_receipt),
            "--peer-release",
            str(peer_release_receipt),
            "--partition",
            str(partition_receipt),
            "--heal",
            str(heal_receipt),
            "--clock-skew",
            f"{EDGE_HUB}=0",
            "--clock-skew",
            f"{PEER_HUB}=0",
            "--out",
            str(verdict_path),
            "--python-bin",
            sys.executable,
        ),
    )
    _assert_success(offline, phase="offline")

    baseline_document = read_json(baseline_receipt)
    partition_document = read_json(partition_receipt)
    heal_document = read_json(heal_receipt)
    verdict = read_json(verdict_path)
    baseline_peer = read_json_mapping(baseline_document, "sync", "peer")
    partition_peer = read_json_mapping(partition_document, "sync", "peer")
    heal_peer = read_json_mapping(heal_document, "sync", "peer")
    assert baseline_peer["cursor"] == partition_peer["cursor"] == 1
    assert partition_peer["consecutive_failures"] == 1
    assert str(partition_peer["last_error"]).startswith("MultiHubFetchError:")
    assert event_rows(peer_db) == [
        ("claim", f"{RUN_ID}.contest", "claimed"),
        ("release", f"{RUN_ID}.contest", ""),
        ("idempotency", "", ""),
    ]
    assert (
        heal_peer["cursor"]
        == assert_release_commit(peer_db, task_id=f"{RUN_ID}.contest", owner=f"{NAMESPACE}/peer")
        == 3
    )
    assert verdict["verdict"] == "pass"
    assert verdict["run_id"] == RUN_ID
    claims = verdict["claims"]
    assert isinstance(claims, dict)
    assert claims == {
        "observed_semantic_view_froze": True,
        "peer_release_merged_after_heal": True,
        "physical_host_separation_proven": False,
        "retained_contest_refused_during_link_loss": True,
        "second_heal_merge_was_idempotent": True,
    }
    assert verdict_path.stat().st_mode & 0o777 == 0o600
    assert ROOT.joinpath("demos/cross-hub/partition_drill.sh").is_file()


def read_json_mapping(document: object, *keys: str) -> dict[str, object]:
    """Return one nested JSON mapping from a receipt assertion path."""
    value = document
    for key in keys:
        assert isinstance(value, dict)
        value = value[key]
    assert isinstance(value, dict)
    return value


def test_partition_phase_releases_an_unexpected_grant(tmp_path: Path) -> None:
    """Prove the fail-closed error path leaves no live probe claim behind."""
    peer_db = tmp_path / "peer.db"
    edge_db = tmp_path / "edge.db"
    state_dir = tmp_path / "state"
    repo = git_repo(tmp_path)
    output = tmp_path / "must-not-exist.json"

    with running_peer_hub(tmp_path, db_path=peer_db) as peer_uri:
        config = write_config(tmp_path, state_dir=state_dir, peer_uri=peer_uri)
        with running_edge_hub(tmp_path, db_path=edge_db, peer_uri=peer_uri) as edge_uri:
            result = run_phase(
                "partition",
                edge_args(
                    edge_uri=edge_uri,
                    config=config,
                    state_dir=state_dir,
                    repo=repo,
                    host_label="edge-test-host",
                    output=output,
                ),
            )
            assert result.returncode == 2
            assert "edge granted during the partition" in result.stderr
            assert not output.exists()

    task_id = f"{RUN_ID}.partition-denial"
    timeline_result = subprocess.run(
        [
            str(SYNAPSE_BIN),
            "event-query",
            str(edge_db),
            f"task {task_id} timeline",
            "--json",
        ],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert timeline_result.returncode == 0, timeline_result.stderr
    timeline: object = json.loads(timeline_result.stdout)
    assert isinstance(timeline, dict)
    records = timeline["records"]
    assert isinstance(records, list)
    assert all(isinstance(record, dict) for record in records)
    typed_records = cast("list[dict[str, object]]", records)
    assert [record["kind"] for record in typed_records] == ["claim", "release"]
    assert typed_records[0]["owner"] == f"{NAMESPACE}/edge"
