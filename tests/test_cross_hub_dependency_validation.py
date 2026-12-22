# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict cross-hub dependency evidence-validator regressions
"""Pin exact timeline, edge, clock, and strict-JSON validation semantics."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from hang_guard import HANG_GUARD_SECONDS

_ROOT = Path(__file__).resolve().parents[1]
_VALIDATOR = _ROOT / "demos" / "cross-hub" / "dependency_unblock_validate.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    """Run the adjacent validator through its shipped command surface."""
    return subprocess.run(
        [sys.executable, str(_VALIDATOR), *args],
        cwd=_ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )


def _write_json(tmp_path: Path, document: object, *, name: str = "evidence.json") -> Path:
    """Write one ordinary JSON fixture."""
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _timeline(task: str) -> dict[str, Any]:
    """Return a minimal valid event-query timeline."""
    return {
        "kind": "task_timeline",
        "records": [
            {"seq": 2, "kind": "claim", "task_id": task},
            {"seq": 3, "kind": "release", "task_id": task},
        ],
    }


def _verdict() -> dict[str, Any]:
    """Return the minimal exact positive federated-causality document."""
    return {
        "clock_skew": {
            "measurements": {"hub-a": 0.01, "hub-b": 0.0},
            "warnings": [],
        },
        "direct": [
            {
                "basis": "dependency",
                "dst": {"hub_id": "hub-a", "seq": 2},
                "node": {
                    "hub_id": "hub-b",
                    "kind": "release",
                    "seq": 4,
                    "task_id": "demo.producer",
                },
                "relation": "federation",
                "src": {"hub_id": "hub-b", "seq": 4},
            },
            {
                "basis": "lifecycle",
                "dst": {"hub_id": "hub-a", "seq": 2},
                "node": {
                    "depends_on": ["demo.producer"],
                    "hub_id": "hub-a",
                    "kind": "ledger_task",
                    "seq": 1,
                    "status": "open",
                    "task_id": "demo.consumer",
                },
                "relation": "lifecycle",
                "src": {"hub_id": "hub-a", "seq": 1},
            },
        ],
        "direction": "causes",
        "hubs": ["hub-a", "hub-b"],
        "node": {
            "hub_id": "hub-a",
            "kind": "claim",
            "seq": 2,
            "task_id": "demo.consumer",
        },
        "present": True,
        "ref": {"hub_id": "hub-a", "seq": 2},
        "transitive": [
            {
                "hub_id": "hub-b",
                "kind": "ledger_task",
                "seq": 1,
                "status": "open",
                "task_id": "demo.producer",
            },
            {
                "hub_id": "hub-b",
                "kind": "claim",
                "seq": 2,
                "status": "claimed",
                "task_id": "demo.producer",
            },
            {
                "hub_id": "hub-b",
                "kind": "ledger_task",
                "seq": 3,
                "status": "done",
                "task_id": "demo.producer",
            },
            {
                "hub_id": "hub-b",
                "kind": "release",
                "seq": 4,
                "task_id": "demo.producer",
            },
            {
                "depends_on": ["demo.producer"],
                "hub_id": "hub-a",
                "kind": "ledger_task",
                "seq": 1,
                "status": "open",
                "task_id": "demo.consumer",
            },
        ],
        "unsupported": [],
    }


def test_timeline_and_verdict_accept_only_the_expected_positive_shapes(tmp_path: Path) -> None:
    """Exercise all three validator actions on their exact positive contracts."""
    producer_timeline = _write_json(tmp_path, _timeline("demo.producer"), name="producer.json")
    producer = _run("timeline", str(producer_timeline), "producer", "demo.producer")
    assert producer.returncode == 0, producer.stderr
    assert producer.stdout.strip() == "2"

    consumer_timeline = _write_json(tmp_path, _timeline("demo.consumer"), name="consumer.json")
    consumer = _run("timeline", str(consumer_timeline), "consumer", "demo.consumer")
    assert consumer.returncode == 0, consumer.stderr
    assert consumer.stdout.strip() == "2"

    verdict_path = _write_json(tmp_path, _verdict(), name="verdict.json")
    verdict = _run("verdict", str(verdict_path), "hub-b", "hub-a", "demo")
    assert verdict.returncode == 0, verdict.stderr
    assert verdict.stdout == ""


def _invalid_verdict(case: str) -> dict[str, Any]:
    """Return one targeted corruption of the positive verdict fixture."""
    document = copy.deepcopy(_verdict())
    edge = document["direct"][0]
    done = document["transitive"][2]
    if case == "wrong-direction":
        document["direction"] = "effects"
    elif case == "not-present":
        document["present"] = False
    elif case == "extra-hub":
        document["hubs"].append("hub-c")
    elif case == "wrong-node":
        document["node"]["task_id"] = "other.consumer"
    elif case == "wrong-ref":
        document["ref"]["seq"] = 9
    elif case == "wrong-relation":
        edge["relation"] = "lifecycle"
    elif case == "wrong-basis":
        edge["basis"] = "contention"
    elif case == "wrong-release-task":
        edge["node"]["task_id"] = "other.producer"
    elif case == "wrong-source-ref":
        edge["src"]["seq"] = 9
    elif case == "duplicate-dependency":
        document["direct"].append(copy.deepcopy(edge))
    elif case == "missing-lifecycle-direct":
        del document["direct"][1]
    elif case == "extra-direct-cause":
        document["direct"].append(
            {
                "basis": "contention",
                "node": {"hub_id": "hub-a", "kind": "claim", "task_id": "other"},
                "relation": "contention",
            }
        )
    elif case == "unsupported-event":
        document["unsupported"] = [{"hub_id": "hub-b", "seq": 8, "kind": "future"}]
    elif case == "missing-done":
        del document["transitive"][2]
    elif case == "claim-task-update-not-ledger":
        done["kind"] = "task_update"
    elif case == "done-after-release":
        done["seq"] = 5
    elif case == "missing-producer-open":
        del document["transitive"][0]
    elif case == "missing-producer-claim":
        del document["transitive"][1]
    elif case == "wrong-consumer-dependency":
        document["transitive"][4]["depends_on"] = ["other.producer"]
    elif case == "consumer-declaration-after-claim":
        document["transitive"][4]["seq"] = 3
    elif case == "missing-hub-skew":
        del document["clock_skew"]["measurements"]["hub-a"]
    elif case == "unexpected-hub-skew":
        document["clock_skew"]["measurements"]["hub-c"] = 0.0
    elif case == "clock-warning":
        document["clock_skew"]["warnings"] = ["hub-a skew exceeds threshold"]
    elif case == "string-clock-skew":
        document["clock_skew"]["measurements"]["hub-a"] = "0.01"
    elif case == "duplicate-hub-label":
        document["hubs"] = ["hub-a", "hub-b", "hub-a"]
    elif case == "non-string-hub-label":
        document["hubs"] = ["hub-a", {"id": "hub-b"}]
    else:
        raise AssertionError(f"unknown fixture case {case}")
    return document


@pytest.mark.parametrize(
    "case",
    [
        "wrong-direction",
        "not-present",
        "extra-hub",
        "wrong-node",
        "wrong-ref",
        "wrong-relation",
        "wrong-basis",
        "wrong-release-task",
        "wrong-source-ref",
        "duplicate-dependency",
        "missing-lifecycle-direct",
        "extra-direct-cause",
        "unsupported-event",
        "missing-done",
        "claim-task-update-not-ledger",
        "done-after-release",
        "missing-producer-open",
        "missing-producer-claim",
        "wrong-consumer-dependency",
        "consumer-declaration-after-claim",
        "missing-hub-skew",
        "unexpected-hub-skew",
        "clock-warning",
        "string-clock-skew",
        "duplicate-hub-label",
        "non-string-hub-label",
    ],
)
def test_verdict_refuses_edge_lifecycle_and_clock_ambiguity(tmp_path: Path, case: str) -> None:
    """Reject every substitution that could turn a nearby event into proof."""
    path = _write_json(tmp_path, _invalid_verdict(case))
    result = _run("verdict", str(path), "hub-b", "hub-a", "demo")
    assert result.returncode == 2
    assert result.stderr.startswith("error: ")


@pytest.mark.parametrize(
    ("mutation", "error_fragment"),
    [
        ("duplicate-claim", "exactly one claim"),
        ("missing-release", "exactly one release"),
        ("release-before-claim", "release does not follow"),
        ("wrong-task", "exactly one claim"),
        ("boolean-seq", "positive integer"),
    ],
)
def test_timeline_refuses_ambiguous_or_reversed_lifecycle(
    tmp_path: Path,
    mutation: str,
    error_fragment: str,
) -> None:
    """Require one positive claim followed by one release for the exact task."""
    document = _timeline("demo.consumer")
    if mutation == "duplicate-claim":
        document["records"].append({"seq": 4, "kind": "claim", "task_id": "demo.consumer"})
    elif mutation == "missing-release":
        document["records"] = document["records"][:1]
    elif mutation == "release-before-claim":
        document["records"][1]["seq"] = 1
    elif mutation == "wrong-task":
        document["records"][0]["task_id"] = "other.consumer"
    elif mutation == "boolean-seq":
        document["records"][0]["seq"] = True
    path = _write_json(tmp_path, document)
    result = _run("timeline", str(path), "consumer", "demo.consumer")
    assert result.returncode == 2
    assert error_fragment in result.stderr


def test_strict_reader_refuses_duplicate_nonfinite_oversize_and_symlink(tmp_path: Path) -> None:
    """Keep malformed or indirect evidence outside every semantic check."""
    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text('{"kind":"task_timeline","kind":"task_timeline"}', encoding="utf-8")
    duplicate_result = _run("timeline", str(duplicate), "consumer", "demo.consumer")
    assert duplicate_result.returncode == 2
    assert "duplicate JSON key" in duplicate_result.stderr

    nonfinite = tmp_path / "nonfinite.json"
    nonfinite.write_text('{"clock_skew":NaN}', encoding="utf-8")
    nonfinite_result = _run("verdict", str(nonfinite), "hub-b", "hub-a", "demo")
    assert nonfinite_result.returncode == 2
    assert "non-finite JSON constant" in nonfinite_result.stderr

    invalid_utf8 = tmp_path / "invalid-utf8.json"
    invalid_utf8.write_bytes(b"\xff")
    invalid_result = _run("timeline", str(invalid_utf8), "consumer", "demo.consumer")
    assert invalid_result.returncode == 2
    assert "not strict JSON" in invalid_result.stderr

    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b" " * 1_048_577)
    oversized_result = _run("timeline", str(oversized), "consumer", "demo.consumer")
    assert oversized_result.returncode == 2
    assert "exceeds 1048576 bytes" in oversized_result.stderr

    target = _write_json(tmp_path, _timeline("demo.consumer"), name="target.json")
    indirect = tmp_path / "indirect.json"
    indirect.symlink_to(target)
    indirect_result = _run("timeline", str(indirect), "consumer", "demo.consumer")
    assert indirect_result.returncode == 2
    assert "evidence must be a regular file" in indirect_result.stderr

    overflow = tmp_path / "overflow.json"
    overflow.write_text('{"value":1e400}', encoding="utf-8")
    overflow_result = _run("timeline", str(overflow), "consumer", "demo.consumer")
    assert overflow_result.returncode == 2
    assert "non-finite JSON number" in overflow_result.stderr
