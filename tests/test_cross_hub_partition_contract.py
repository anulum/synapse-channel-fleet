# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub partition phase-contract regressions
"""Pin metadata, command-output, Fleet-status, and advisory-view contracts."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import cast

import pytest

from cross_hub_partition_contract_support import baseline_case
from cross_hub_partition_imports import main
from cross_hub_partition_test_support import EDGE_HUB, PEER_HUB, read_json


def _replace_option(arguments: list[str], option: str, value: str) -> list[str]:
    changed = list(arguments)
    changed[changed.index(option) + 1] = value
    return changed


def _mapping(value: object) -> Mapping[str, object]:
    assert isinstance(value, Mapping)
    return cast("Mapping[str, object]", value)


def _mutable_rows(value: object) -> list[dict[str, object]]:
    assert isinstance(value, list)
    assert all(isinstance(row, dict) for row in value)
    return cast("list[dict[str, object]]", value)


def _mutate_json(path: Path, mutation: str) -> None:
    document = dict(read_json(path))
    if mutation == "status-peers-type":
        document["peers"] = {}
    elif mutation == "status-peer-count":
        document["peers"] = []
    elif mutation == "status-local-id":
        document["local_id"] = ""
    elif mutation == "status-written-type":
        document["written_at"] = "now"
    elif mutation == "status-peer-id":
        _mutable_rows(document["peers"])[0]["peer_id"] = "other"
    elif mutation == "status-cursor-bool":
        _mutable_rows(document["peers"])[0]["cursor"] = True
    elif mutation == "status-dirty-success":
        _mutable_rows(document["peers"])[0]["consecutive_failures"] = 1
    elif mutation == "status-caught-up-type":
        _mutable_rows(document["peers"])[0]["caught_up"] = "yes"
    elif mutation == "observed-advisory":
        document["advisory"] = "authoritative"
    elif mutation == "observed-peer-count":
        peers = _mutable_rows(document["peers"])
        peers.append(dict(peers[0]))
    elif mutation == "observed-peer-id":
        _mutable_rows(document["peers"])[0]["peer_id"] = "other"
    elif mutation == "observed-cursor":
        _mutable_rows(document["peers"])[0]["cursor"] = 2
    elif mutation == "observed-last-success":
        _mutable_rows(document["peers"])[0]["last_success_at"] = 22.0
    elif mutation == "observed-task-type":
        document["tasks"] = [7]
    elif mutation == "observed-claimant-type":
        _mutable_rows(document["tasks"])[0]["claimed_by"] = 7
    elif mutation == "observed-claim-hub-type":
        _mutable_rows(document["tasks"])[0]["claim_hub"] = 7
    elif mutation == "observed-progress-bool":
        document["progress_notes"] = True
    elif mutation == "observed-contest-missing":
        document["tasks"] = []
    else:
        raise AssertionError(f"unknown mutation: {mutation}")
    path.write_text(json.dumps(document), encoding="utf-8")


def test_baseline_receipt_normalises_the_exact_contract(tmp_path: Path) -> None:
    """Build a receipt only from exact granted/partitioned and advisory evidence."""
    case = baseline_case(tmp_path)
    assert main(case.arguments) == 0
    receipt = read_json(case.output)
    assert receipt["phase"] == "baseline"
    assert receipt["edge_hub_id"] == EDGE_HUB
    assert receipt["peer_hub_id"] == PEER_HUB
    assert _mapping(receipt["edge_probe"]) == {
        "exit_code": 1,
        "outcome": "partitioned",
        "output": (
            "claim denied for 'cross-hub-partition-test.baseline-denial': claim refused: "
            "this hub does not own namespace 'CROSS-HUB-PARTITION' (partitioned)"
        ),
    }
    sync = _mapping(receipt["sync"])
    assert _mapping(sync["peer"])["cursor"] == 1
    observed = _mapping(receipt["observed"])
    assert len(_mutable_rows(observed["tasks"])) == 1


@pytest.mark.parametrize(
    ("option", "value", "error"),
    [
        ("--run-id", "bad/id", "run_id must be a safe identifier"),
        ("--namespace", "x" * 49, "namespace must be a safe identifier"),
        ("--edge-hub", PEER_HUB, "edge and peer hub ids must differ"),
        ("--host-label", " ", "host_label must be a non-empty string"),
    ],
)
def test_metadata_refuses_unsafe_or_ambiguous_identity(
    tmp_path: Path,
    option: str,
    value: str,
    error: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Keep unsafe identifiers and same-hub evidence out of receipts."""
    case = baseline_case(tmp_path)
    assert main(_replace_option(case.arguments, option, value)) == 2
    assert error in capsys.readouterr().err
    assert not case.output.exists()


@pytest.mark.parametrize(
    ("target", "mutation", "error"),
    [
        ("status", "status-peers-type", "status peers must be a list"),
        ("status", "status-peer-count", "status must contain exactly one peer"),
        ("status", "status-local-id", "status local_id must be a non-empty string"),
        ("status", "status-written-type", "status written_at must be a finite number"),
        ("status", "status-peer-id", "status peer_id does not match"),
        ("status", "status-cursor-bool", "status cursor must be an integer"),
        ("status", "status-dirty-success", "successful drill sync is not clean"),
        ("status", "status-caught-up-type", "status caught_up must be boolean"),
        ("observed", "observed-advisory", "missing the exact advisory boundary"),
        ("observed", "observed-peer-count", "exactly one peer"),
        ("observed", "observed-peer-id", "observed peer_id does not match"),
        ("observed", "observed-cursor", "cursor/failure state disagrees"),
        ("observed", "observed-last-success", "last_success_at disagrees"),
        ("observed", "observed-task-type", "observed task 0 must be an object"),
        ("observed", "observed-claimant-type", "claimed_by is invalid"),
        ("observed", "observed-claim-hub-type", "claim_hub is invalid"),
        ("observed", "observed-progress-bool", "progress_notes must be an integer"),
        ("observed", "observed-contest-missing", "not the isolated peer contest"),
    ],
)
def test_status_and_observed_contracts_fail_closed(
    tmp_path: Path,
    target: str,
    mutation: str,
    error: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Reject structurally nearby but semantically insufficient Fleet snapshots."""
    case = baseline_case(tmp_path)
    _mutate_json(case.status if target == "status" else case.observed, mutation)
    assert main(case.arguments) == 2
    assert error in capsys.readouterr().err
    assert not case.output.exists()


@pytest.mark.parametrize("mutation", ["peer-id", "state-dir"])
def test_config_contract_binds_one_named_peer_and_state_directory(
    tmp_path: Path,
    mutation: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Reject valid Fleet configs that identify a different drill boundary."""
    case = baseline_case(tmp_path)
    arguments = list(case.arguments)
    if mutation == "peer-id":
        document = dict(read_json(case.config))
        _mutable_rows(document["peers"])[0]["id"] = "other-peer"
        case.config.write_text(json.dumps(document), encoding="utf-8")
        expected = "exactly the named peer"
    else:
        arguments = _replace_option(arguments, "--state-dir", str(tmp_path / "other-state"))
        expected = "state directory disagrees"
    assert main(arguments) == 2
    assert expected in capsys.readouterr().err
    assert not case.output.exists()
