# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict cross-hub dependency-unblock evidence validation
"""Validate task timelines and federated causality output for the cross-hub ceremony."""

from __future__ import annotations

import math
import sys
from collections.abc import Mapping

from dependency_evidence_io import EvidenceError, read_document


def _exact_seq(value: object, *, label: str) -> int:
    """Return an exact positive event sequence."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise EvidenceError(f"{label} must be a positive integer")
    return value


def _task_records(document: Mapping[str, object], task: str) -> list[Mapping[str, object]]:
    """Return mappings for one task from an event-query timeline."""
    if document.get("kind") != "task_timeline":
        raise EvidenceError("timeline kind must be task_timeline")
    records = document.get("records")
    if not isinstance(records, list):
        raise EvidenceError("timeline has no records array")
    return [
        record
        for record in records
        if isinstance(record, Mapping) and record.get("task_id") == task
    ]


def _single_kind(
    records: list[Mapping[str, object]],
    kind: str,
    *,
    label: str,
) -> Mapping[str, object]:
    """Return the sole record of ``kind`` or refuse ambiguity."""
    matches = [record for record in records if record.get("kind") == kind]
    if len(matches) != 1:
        raise EvidenceError(f"{label} requires exactly one {kind} record")
    return matches[0]


def _timeline_claim_seq(document: Mapping[str, object], role: str, task: str) -> int:
    """Validate one completed demo phase and return its claim sequence."""
    if role not in {"producer", "consumer"}:
        raise EvidenceError("timeline role must be producer or consumer")
    records = _task_records(document, task)
    claim_seq = _exact_seq(_single_kind(records, "claim", label=role).get("seq"), label="claim seq")
    release_seq = _exact_seq(
        _single_kind(records, "release", label=role).get("seq"),
        label="release seq",
    )
    if release_seq <= claim_seq:
        raise EvidenceError("release does not follow the claim")
    return claim_seq


def _same_ref(value: object, *, hub_id: str, seq: int) -> bool:
    """Return whether a JSON value is the expected federated event reference."""
    return isinstance(value, Mapping) and value.get("hub_id") == hub_id and value.get("seq") == seq


def _single_node(
    nodes: list[object],
    *,
    hub_id: str,
    task_id: str,
    kind: str,
    label: str,
    status: str | None = None,
) -> Mapping[str, object]:
    """Return one exact causal node or refuse missing/duplicate lifecycle evidence."""
    matches = [
        node
        for node in nodes
        if isinstance(node, Mapping)
        and (node.get("hub_id"), node.get("task_id"), node.get("kind")) == (hub_id, task_id, kind)
        and (status is None or node.get("status") == status)
    ]
    if len(matches) != 1:
        raise EvidenceError(f"producer/consumer graph requires exactly one {label}")
    return matches[0]


def _validate_verdict(
    document: Mapping[str, object],
    *,
    producer_hub: str,
    consumer_hub: str,
    run_id: str,
) -> None:
    """Require the exact producer-release to consumer-claim federation edge."""
    if document.get("direction") != "causes" or document.get("present") is not True:
        raise EvidenceError("verdict is not a present causes query")
    hubs = document.get("hubs")
    if (
        not isinstance(hubs, list)
        or len(hubs) != 2
        or any(not isinstance(hub, str) for hub in hubs)
        or set(hubs) != {producer_hub, consumer_hub}
    ):
        raise EvidenceError("verdict does not name exactly the two expected hubs")
    node = document.get("node")
    if not isinstance(node, Mapping):
        raise EvidenceError("verdict has no queried node")
    if (
        node.get("hub_id"),
        node.get("kind"),
        node.get("task_id"),
    ) != (consumer_hub, "claim", f"{run_id}.consumer"):
        raise EvidenceError("queried node is not the expected consumer claim")
    consumer_seq = _exact_seq(node.get("seq"), label="consumer claim seq")
    producer_task = f"{run_id}.producer"
    consumer_task = f"{run_id}.consumer"
    if not _same_ref(document.get("ref"), hub_id=consumer_hub, seq=consumer_seq):
        raise EvidenceError("verdict ref does not match the consumer claim")
    if document.get("unsupported") != []:
        raise EvidenceError("verdict contains unsupported coordination events")
    direct = document.get("direct")
    if not isinstance(direct, list):
        raise EvidenceError("verdict has no direct causes")
    dependency_matches: list[Mapping[str, object]] = []
    lifecycle_matches: list[Mapping[str, object]] = []
    producer_release_seq = 0
    for link in direct:
        if not isinstance(link, Mapping):
            continue
        cause = link.get("node")
        if not isinstance(cause, Mapping):
            continue
        if (
            link.get("relation") == "federation"
            and link.get("basis") == "dependency"
            and (
                cause.get("hub_id"),
                cause.get("kind"),
                cause.get("task_id"),
            )
            == (producer_hub, "release", producer_task)
        ):
            producer_seq = _exact_seq(cause.get("seq"), label="producer release seq")
            if not _same_ref(link.get("src"), hub_id=producer_hub, seq=producer_seq):
                raise EvidenceError("dependency source ref does not match producer release")
            if not _same_ref(link.get("dst"), hub_id=consumer_hub, seq=consumer_seq):
                raise EvidenceError("dependency destination ref does not match consumer claim")
            producer_release_seq = producer_seq
            dependency_matches.append(link)
        if (
            link.get("relation") == "lifecycle"
            and link.get("basis") == "lifecycle"
            and (
                cause.get("hub_id"),
                cause.get("kind"),
                cause.get("task_id"),
                cause.get("status"),
                cause.get("depends_on"),
            )
            == (consumer_hub, "ledger_task", consumer_task, "open", [producer_task])
        ):
            consumer_open_seq = _exact_seq(cause.get("seq"), label="consumer open seq")
            if not _same_ref(link.get("src"), hub_id=consumer_hub, seq=consumer_open_seq):
                raise EvidenceError("lifecycle source ref does not match consumer declaration")
            if not _same_ref(link.get("dst"), hub_id=consumer_hub, seq=consumer_seq):
                raise EvidenceError("lifecycle destination ref does not match consumer claim")
            lifecycle_matches.append(link)
    if len(dependency_matches) != 1:
        raise EvidenceError("expected exactly one producer-release federation dependency")
    if len(lifecycle_matches) != 1 or len(direct) != 2:
        raise EvidenceError(
            "expected exactly one consumer lifecycle cause and no other direct cause"
        )
    transitive = document.get("transitive")
    if not isinstance(transitive, list):
        raise EvidenceError("verdict has no transitive causes")
    producer_open = _single_node(
        transitive,
        hub_id=producer_hub,
        task_id=producer_task,
        kind="ledger_task",
        status="open",
        label="producer open ledger snapshot",
    )
    producer_claim = _single_node(
        transitive,
        hub_id=producer_hub,
        task_id=producer_task,
        kind="claim",
        status="claimed",
        label="producer claim",
    )
    producer_done = _single_node(
        transitive,
        hub_id=producer_hub,
        task_id=producer_task,
        kind="ledger_task",
        status="done",
        label="producer done ledger snapshot",
    )
    producer_release = _single_node(
        transitive,
        hub_id=producer_hub,
        task_id=producer_task,
        kind="release",
        label="producer release",
    )
    consumer_open = _single_node(
        transitive,
        hub_id=consumer_hub,
        task_id=consumer_task,
        kind="ledger_task",
        status="open",
        label="consumer open ledger snapshot",
    )
    producer_sequences = [
        _exact_seq(producer_open.get("seq"), label="producer open seq"),
        _exact_seq(producer_claim.get("seq"), label="producer claim seq"),
        _exact_seq(producer_done.get("seq"), label="producer done seq"),
        _exact_seq(producer_release.get("seq"), label="producer release seq"),
    ]
    if producer_sequences != sorted(set(producer_sequences)):
        raise EvidenceError("producer lifecycle is not open -> claim -> done -> release")
    if producer_sequences[-1] != producer_release_seq:
        raise EvidenceError("direct producer release is not the transitive lifecycle release")
    consumer_open_seq = _exact_seq(consumer_open.get("seq"), label="consumer open seq")
    if consumer_open_seq >= consumer_seq:
        raise EvidenceError("consumer dependency declaration does not precede its claim")
    if consumer_open.get("depends_on") != [producer_task]:
        raise EvidenceError(
            "consumer ledger snapshot does not name exactly the producer dependency"
        )
    clock_skew = document.get("clock_skew")
    if not isinstance(clock_skew, Mapping):
        raise EvidenceError("verdict has no clock-skew evidence")
    measurements = clock_skew.get("measurements")
    if not isinstance(measurements, Mapping) or set(measurements) != {
        producer_hub,
        consumer_hub,
    }:
        raise EvidenceError("clock-skew evidence does not name exactly both hubs")
    if any(
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        for value in measurements.values()
    ):
        raise EvidenceError("clock-skew measurements must be finite numbers")
    if clock_skew.get("warnings") != []:
        raise EvidenceError("clock-skew warning makes cross-hub ordering insufficient")


def main(argv: list[str] | None = None) -> int:
    """Run one strict evidence validation action.

    Parameters
    ----------
    argv : list[str] | None, optional
        ``timeline FILE ROLE TASK`` or
        ``verdict FILE PRODUCER_HUB CONSUMER_HUB RUN_ID``.

    Returns
    -------
    int
        Zero for valid evidence and two for malformed or insufficient evidence.
    """
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        if len(arguments) == 4 and arguments[0] == "timeline":
            print(_timeline_claim_seq(read_document(arguments[1]), arguments[2], arguments[3]))
            return 0
        if len(arguments) == 5 and arguments[0] == "verdict":
            _validate_verdict(
                read_document(arguments[1]),
                producer_hub=arguments[2],
                consumer_hub=arguments[3],
                run_id=arguments[4],
            )
            return 0
        raise EvidenceError(
            "usage: timeline FILE ROLE TASK | verdict FILE PRODUCER_HUB CONSUMER_HUB RUN_ID"
        )
    except (OSError, EvidenceError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
