# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — two-hub logs with model usage and an operation chain
"""Federated logs carrying every correlation contract v1 record kind Fleet projects."""

from __future__ import annotations

from synapse_channel.core.accounting import USAGE_NOTE_KIND, format_usage_note
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent

from otel_test_support import HUB_A, HUB_B, NOW, federated_logs, stored

TARGET = "out/private-location.txt"
"""An operation target the journal keeps and no span may carry."""

OBSERVATION = "private observation text"
"""Observation text the journal keeps and no span may carry."""


def _operation(seq: int, ts: float, kind: str, **fields: object) -> StoredEvent:
    payload: dict[str, object] = {"task_id": "producer", "operation_id": "op-1", "sender": "P/w"}
    payload.update(fields)
    return stored(seq, ts, kind, **payload)


def _usage(seq: int, task: str, author: str) -> StoredEvent:
    """Return one usage note; ``kind`` is a payload field, so ``stored`` cannot build it."""
    text = format_usage_note(model="m-1", calls=2, input_tokens=9, output_tokens=0, cost=0.25)
    payload = {"task_id": task, "kind": USAGE_NOTE_KIND, "text": text, "author": author}
    return StoredEvent(
        seq=seq, ts=NOW - 17 + seq / 10, kind=EventKind.LEDGER_PROGRESS, payload=payload
    )


def correlated_logs() -> dict[str, tuple[StoredEvent, ...]]:
    """Add usage on hub A and a verified operation on hub B to the base logs."""
    logs = federated_logs()
    hub_a = (*logs[HUB_A], _usage(5, "producer", "agent-a"), _usage(6, "ghost", ""))
    declared, outcome, verified = (
        EventKind.OPERATION_DECLARED,
        EventKind.OPERATION_OUTCOME,
        EventKind.OPERATION_VERIFIED,
    )
    hub_b = (
        *logs[HUB_B],
        _operation(
            4, NOW - 13, declared, effect="file", path=TARGET, sha256="e" * 64, snapshot_epoch=1
        ),
        _operation(
            5,
            NOW - 12,
            outcome,
            state="confirmed_done",
            boundary="worker_process",
            external_effect="unknown",
            observation=OBSERVATION,
        ),
        _operation(
            6,
            NOW - 11,
            verified,
            verifier="file_change",
            communication="confirmed_done",
            effect="observed",
            result="verified",
            observation=OBSERVATION,
            evidence={"sha256": "e" * 64},
        ),
        _operation(7, NOW - 10, verified, operation_id=""),
    )
    return {HUB_A: hub_a, HUB_B: hub_b}
