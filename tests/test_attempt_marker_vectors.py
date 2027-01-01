# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — read-back of Git attempt markers
"""Read the shared Git objects through the Fleet evidence collector."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from synapse_fleet.operation_evidence import OperationFacts, attempt_states, collect

FIXTURE = Path(__file__).parent / "fixtures" / "attempt_markers.json"
SHA256 = "ab379c782f202a3181beabfa9ec4b626a9e33df049b82c53ca513589f4cbe67e"


@pytest.mark.parametrize("index", range(4))
@pytest.mark.parametrize("choice", ["expect", "refuse"])
def test_attempt_marker_readback(index: int, choice: str) -> None:
    raw = FIXTURE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SHA256
    data = json.loads(raw)
    case = data["objects"][index]
    kind = case["kind"]
    operation = data["operation_id"]
    attempt = data["attempt_id"]
    job = {"task_id": "T", "operation_id": operation}
    facts = OperationFacts()
    collect("claim", 1, {"task_id": "T", "owner": "P/worker", "epoch": 1}, facts)
    collect(
        "operation_declared",
        2,
        {
            **job,
            "sender": "P/worker",
            "effect": "git_publication",
            "intent_sha256": data["intent_sha256"],
            "snapshot_epoch": 1,
        },
        facts,
    )
    collect(
        "operation_attempt_answered",
        3,
        {**job, "sender": "P/worker", "answer": "approved_fresh", "attempt_id": attempt},
        facts,
    )
    listed = [{"operation_id": operation, "attempt_id": attempt}]
    collect("operation_stopped", 4, {"scope": "operation:" + operation, "listed": listed}, facts)
    marker = {
        **job,
        "attempt_id": attempt,
        "marker_ref": data["marker_ref"],
        "object_format": case["format"],
    }
    seq = 5
    if kind == "sealed":
        # Both readings follow the same successful seal, including the conflicting reading.
        collect(
            "operation_sealed",
            seq,
            {
                **marker,
                "sender": "S/sealer",
                "marker_object": case["expect"],
                "observation": "landed",
            },
            facts,
        )
        seq += 1
    assert not facts.malformed and not facts.scope_malformed
    collect(
        "operation_stop_readback",
        seq,
        {
            **marker,
            "sender": "R/reader",
            "stop_seq": 4,
            "marker_object": case[choice],
            "result": kind,
        },
        facts,
    )
    assert not facts.scope_malformed
    if choice == "refuse":
        assert facts.malformed == [(seq, "a stop read-back marker does not match the declaration")]
        assert not facts.stop_readbacks
    else:
        assert not facts.malformed
        assert facts.stop_readbacks == {(4, attempt): kind}
        (state,) = attempt_states(facts, operation)
        assert state.ended
        assert state.sealed == (kind == "sealed")
        assert state.applied == (kind == "applied")
