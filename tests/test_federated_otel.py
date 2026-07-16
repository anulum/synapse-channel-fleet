# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — pure federated OTel projection contracts
"""Exercise global identities, task traces, attributes, links, and refusal."""

from __future__ import annotations

import re

import pytest
from synapse_channel.core.causality_federation import (
    FEDERATION,
    FederatedCausalGraph,
    FederatedEdge,
    FederatedNode,
    HubEventRef,
)
from synapse_channel.core.causality_otel import SPAN_STATUS_ERROR
from synapse_channel.core.journal import EventKind
from synapse_channel.core.lifecycle import TaskStatus

from otel_test_support import HUB_A, HUB_B, NOW, federated_logs, stored
from synapse_fleet.federated_otel import (
    _links_by_destination,
    build_federated_otel_projection,
    span_id_for_hub_event,
)
from synapse_fleet.otel_privacy import SENSITIVE_SPAN_ATTRIBUTES, OtelAttributeProfile


def test_projection_preserves_global_identity_and_cross_hub_dependency() -> None:
    batch = build_federated_otel_projection(federated_logs(), service_name="fleet-demo")

    assert batch.hubs == (HUB_A, HUB_B)
    assert batch.event_count == 7
    assert batch.projection.trace_count == 2
    assert len(batch.projection.spans) == 9
    assert batch.federation_link_count == 1

    event_spans = [span for span in batch.projection.spans if span.parent_span_id_hex]
    seq_one = [span for span in event_spans if dict(span.attributes).get("synapse.seq") == "1"]
    assert len(seq_one) == 2
    assert len({span.span_id_hex for span in seq_one}) == 2

    consumer_claim = next(span for span in event_spans if span.name == "claim consumer")
    assert [(link.relation, link.detail) for link in consumer_claim.links] == [
        ("federation:dependency", "task consumer depends on producer")
    ]
    producer_done = next(
        span for span in event_spans if span.span_id_hex == consumer_claim.links[0].span_id_hex
    )
    assert producer_done.name == "release producer"
    assert dict(producer_done.attributes)["synapse.hub_id"] == HUB_A


def test_projection_is_deterministic_across_mapping_and_event_order() -> None:
    logs = federated_logs()
    reverse_mapping = {HUB_B: tuple(reversed(logs[HUB_B])), HUB_A: tuple(reversed(logs[HUB_A]))}

    first = build_federated_otel_projection(logs)
    second = build_federated_otel_projection(reverse_mapping)

    assert first == second


def test_cross_hub_lifecycle_is_linked_but_same_hub_lifecycle_is_not() -> None:
    logs = {
        HUB_A: (
            stored(1, NOW - 4, EventKind.LEDGER_TASK, task_id="handoff", status="open"),
            stored(2, NOW - 3, EventKind.CLAIM, task_id="local", status="claimed"),
            stored(3, NOW - 2, EventKind.RELEASE, task_id="local"),
        ),
        HUB_B: (stored(1, NOW - 1, EventKind.RELEASE, task_id="handoff"),),
    }

    batch = build_federated_otel_projection(logs)
    linked = [span for span in batch.projection.spans if span.links]

    assert batch.federation_link_count == 1
    assert len(linked) == 1
    assert linked[0].name == "release handoff"
    assert linked[0].links[0].relation == "federation:lifecycle"
    local_release = next(span for span in batch.projection.spans if span.name == "release local")
    assert local_release.links == ()


def test_non_graph_events_are_ignored_and_taskless_graph_events_are_counted() -> None:
    logs = federated_logs()
    logs[HUB_A] = (
        *logs[HUB_A],
        stored(5, NOW - 1, EventKind.CHAT, task_id="not-a-trace"),
        stored(6, NOW, EventKind.RELEASE),
    )

    batch = build_federated_otel_projection(logs)

    assert batch.event_count == 8
    assert batch.projection.skipped_events == 1
    assert all(span.name != "not-a-trace" for span in batch.projection.spans)


def test_taskless_causal_source_cannot_create_an_otel_link() -> None:
    """Ignore a Core edge whose source has no task trace identity."""
    source_ref = HubEventRef(HUB_A, 1)
    destination_ref = HubEventRef(HUB_B, 1)
    graph = FederatedCausalGraph(
        nodes=(
            FederatedNode(
                hub_id=HUB_A,
                seq=1,
                ts=NOW - 1,
                kind=EventKind.RELEASE,
                task_id="",
                owner="",
                status="",
                paths=(),
                worktree="",
                depends_on=(),
                text="",
            ),
            FederatedNode(
                hub_id=HUB_B,
                seq=1,
                ts=NOW,
                kind=EventKind.CLAIM,
                task_id="consumer",
                owner="",
                status="claimed",
                paths=(),
                worktree="",
                depends_on=(),
                text="",
            ),
        ),
        edges=(
            FederatedEdge(
                src=source_ref,
                dst=destination_ref,
                relation=FEDERATION,
                basis="dependency",
                detail="taskless source must not become a trace link",
            ),
        ),
        hubs=(HUB_A, HUB_B),
    )

    assert _links_by_destination(graph) == {}


def test_failed_terminal_is_the_only_error_status() -> None:
    logs = federated_logs()
    logs[HUB_B] = (
        *logs[HUB_B],
        stored(
            4,
            NOW - 13,
            EventKind.LEDGER_TASK,
            task_id="consumer",
            status=TaskStatus.FAILED,
        ),
    )

    batch = build_federated_otel_projection(logs)
    consumer = [span for span in batch.projection.spans if span.name == "consumer"]
    failure = [span for span in batch.projection.spans if span.name == "ledger_task consumer"][-1]

    assert consumer[0].status == SPAN_STATUS_ERROR
    assert failure.status == SPAN_STATUS_ERROR
    producer = next(span for span in batch.projection.spans if span.name == "producer")
    assert producer.status != SPAN_STATUS_ERROR


@pytest.mark.parametrize(
    ("logs", "service_name", "match"),
    [
        ({HUB_A: ()}, "fleet", "at least two"),
        ({"": (), HUB_B: ()}, "fleet", "hub ids"),
        ({"bad\x00hub": (), HUB_B: ()}, "fleet", "hub ids"),
        ({HUB_A: (), HUB_B: ()}, " ", "service name"),
    ],
)
def test_projection_refuses_invalid_federated_inputs(
    logs: dict[str, tuple[object, ...]], service_name: str, match: str
) -> None:
    with pytest.raises(ValueError, match=match):
        build_federated_otel_projection(logs, service_name=service_name)  # type: ignore[arg-type] # malformed input is intentional


@pytest.mark.parametrize(
    ("hub_id", "seq"),
    [("", 1), ("bad\x00hub", 1), (HUB_A, 0), (HUB_A, -1), (HUB_A, True)],
)
def test_global_span_id_refuses_invalid_identity(hub_id: str, seq: int) -> None:
    with pytest.raises(ValueError):
        span_id_for_hub_event(hub_id, seq)


def test_global_span_id_is_stable_lowercase_hex_and_hub_separated() -> None:
    first = span_id_for_hub_event(HUB_A, 1)

    assert first == span_id_for_hub_event(HUB_A, 1)
    assert first != span_id_for_hub_event(HUB_B, 1)
    assert re.fullmatch(r"[0-9a-f]{16}", first)


def test_default_projection_omits_sensitive_attributes() -> None:
    """Keep owner, path, free-text, and worktree data out by default."""
    batch = build_federated_otel_projection(federated_logs(), service_name="fleet-demo")
    event_spans = [span for span in batch.projection.spans if span.parent_span_id_hex]

    assert batch.attribute_profile is OtelAttributeProfile.STRUCTURAL
    for span in event_spans:
        keys = {key for key, _value in span.attributes}
        assert keys.isdisjoint(SENSITIVE_SPAN_ATTRIBUTES)
        assert {"synapse.hub_id", "synapse.task_id"} <= keys


def test_diagnostic_projection_explicitly_includes_sensitive_attributes() -> None:
    """Permit the bounded diagnostic fields only after explicit selection."""
    batch = build_federated_otel_projection(
        federated_logs(),
        service_name="fleet-demo",
        attribute_profile=OtelAttributeProfile.DIAGNOSTIC,
    )
    claim = next(span for span in batch.projection.spans if span.name == "claim consumer")
    attributes = dict(claim.attributes)

    assert batch.attribute_profile is OtelAttributeProfile.DIAGNOSTIC
    assert attributes["synapse.owner"] == "agent-b"
    assert attributes["synapse.paths"] == "src/b.py"
    assert attributes["synapse.worktree"] == "main"


def test_projection_refuses_unbounded_attribute_profile() -> None:
    """Reject a programmatic profile outside the documented finite set."""
    with pytest.raises(ValueError, match="must be one of"):
        build_federated_otel_projection(federated_logs(), attribute_profile="full")
