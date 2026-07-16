# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — project verified multi-hub causality onto OTel span records
"""Build globally stable OpenTelemetry records from several hubs' event logs.

Core owns both the deterministic federated causal graph and the SDK-independent
OTel record contract. Fleet composes those public surfaces here: one task stays
one trace across hubs, while each event span hashes its global
``(hub_id, local_seq)`` identity. Cross-hub edges become links labelled
``federation:<basis>`` so dependency, contention, and lifecycle transitions are
visible without pretending that wall-clock order is shared authority.

This module is pure. It imports no OpenTelemetry SDK, reads no files, contacts
no collector, and grants no coordination authority.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from synapse_channel.core.causality import GRAPH_KINDS, LIFECYCLE
from synapse_channel.core.causality_federation import (
    FEDERATION,
    FederatedCausalGraph,
    FederatedNode,
    HubEventRef,
    build_federated_graph,
)
from synapse_channel.core.causality_otel import (
    SERVICE_NAME,
    SPAN_ID_HEX_LENGTH,
    SPAN_STATUS_ERROR,
    SPAN_STATUS_UNSET,
    OtelProjection,
    OtelSpanRecord,
    SpanLinkRecord,
    span_id_for_root,
    trace_id_for_task,
)
from synapse_channel.core.lifecycle import TaskStatus
from synapse_channel.core.persistence import StoredEvent

from synapse_fleet.otel_privacy import (
    SENSITIVE_SPAN_ATTRIBUTES,
    OtelAttributeProfile,
    parse_otel_attribute_profile,
)

_FEDERATED_EVENT_DOMAIN = b"synapse-fleet:otel:event:"


@dataclass(frozen=True)
class FederatedOtelBatch:
    """A public Core projection plus its federated evidence counters.

    Attributes
    ----------
    projection : synapse_channel.core.causality_otel.OtelProjection
        SDK-independent span records accepted by Core's shipped exporter.
    hubs : tuple[str, ...]
        Authoring hub ids represented by the input logs, sorted.
    event_count : int
        Coordination events represented by the federated graph.
    federation_link_count : int
        Span links whose endpoints different hubs authored.
    attribute_profile : OtelAttributeProfile
        Bounded privacy profile applied to every event span.
    """

    projection: OtelProjection
    hubs: tuple[str, ...]
    event_count: int
    federation_link_count: int
    attribute_profile: OtelAttributeProfile


def span_id_for_hub_event(hub_id: str, seq: int) -> str:
    """Return a deterministic OTel span id for ``(hub_id, seq)``.

    Parameters
    ----------
    hub_id : str
        Non-empty authoring hub id without a NUL byte.
    seq : int
        Positive local event sequence.

    Returns
    -------
    str
        Sixteen lowercase hexadecimal characters (eight bytes).

    Raises
    ------
    ValueError
        If the global event identity is invalid.
    """
    if not hub_id or "\x00" in hub_id:
        raise ValueError("federated OTel hub id must be non-empty and contain no NUL")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq <= 0:
        raise ValueError("federated OTel event sequence must be a positive integer")
    identity = hub_id.encode("utf-8") + b"\x00" + str(seq).encode("ascii")
    return hashlib.sha256(_FEDERATED_EVENT_DOMAIN + identity).hexdigest()[:SPAN_ID_HEX_LENGTH]


def build_federated_otel_projection(
    logs: Mapping[str, Sequence[StoredEvent]],
    *,
    service_name: str = SERVICE_NAME,
    attribute_profile: OtelAttributeProfile | str = OtelAttributeProfile.STRUCTURAL,
) -> FederatedOtelBatch:
    """Project complete peer logs onto one federated OTel batch.

    Parameters
    ----------
    logs : collections.abc.Mapping[str, collections.abc.Sequence[StoredEvent]]
        Complete verified event logs keyed by authoring hub id. Non-causality
        event kinds are excluded exactly as Core's single-hub OTel command does.
    service_name : str, optional
        Non-empty OTel ``service.name`` stamped on every span.
    attribute_profile : OtelAttributeProfile | str, optional
        Bounded event-span privacy profile. ``structural`` is the default;
        ``diagnostic`` explicitly includes owner, path, free-text, and
        worktree fields.

    Returns
    -------
    FederatedOtelBatch
        Core-compatible projection and explicit federation counters.

    Raises
    ------
    ValueError
        If fewer than two hubs are supplied, a hub id, service name, or
        attribute profile is invalid, or Core refuses the merged log.
    """
    clean_service = service_name.strip()
    if not clean_service:
        raise ValueError("federated OTel service name must not be blank")
    if len(logs) < 2:
        raise ValueError("federated OTel export requires at least two hub logs")
    if any(not isinstance(hub_id, str) or not hub_id or "\x00" in hub_id for hub_id in logs):
        raise ValueError("federated OTel hub ids must be non-empty strings without NUL")
    selected_profile = parse_otel_attribute_profile(attribute_profile)

    selected = {
        hub_id: tuple(event for event in events if event.kind in GRAPH_KINDS)
        for hub_id, events in logs.items()
    }
    graph = build_federated_graph(selected)
    by_task: dict[str, list[FederatedNode]] = defaultdict(list)
    skipped = 0
    for node in graph.nodes:
        if node.task_id:
            by_task[node.task_id].append(node)
        else:
            skipped += 1

    links = _links_by_destination(graph)
    spans: list[OtelSpanRecord] = []
    federation_links = 0
    for task_id, nodes in by_task.items():
        spans.append(_root_span(task_id, nodes, graph.hubs, clean_service))
        for node in nodes:
            node_links = links.get(node.ref, ())
            federation_links += sum(
                link.relation.startswith(f"{FEDERATION}:") for link in node_links
            )
            spans.append(
                _event_span(
                    task_id,
                    node,
                    node_links,
                    clean_service,
                    attribute_profile=selected_profile,
                )
            )

    return FederatedOtelBatch(
        projection=OtelProjection(
            spans=tuple(spans),
            trace_count=len(by_task),
            skipped_events=skipped,
            service_name=clean_service,
            filtered_out_tasks=0,
        ),
        hubs=graph.hubs,
        event_count=len(graph.nodes),
        federation_link_count=federation_links,
        attribute_profile=selected_profile,
    )


def _links_by_destination(
    graph: FederatedCausalGraph,
) -> dict[HubEventRef, tuple[SpanLinkRecord, ...]]:
    """Index causal links by their globally identified effect event."""
    by_ref = {node.ref: node for node in graph.nodes}
    links: dict[HubEventRef, list[SpanLinkRecord]] = defaultdict(list)
    for edge in graph.edges:
        if edge.basis == LIFECYCLE and edge.relation != FEDERATION:
            continue
        source = by_ref[edge.src]
        if not source.task_id:
            continue
        relation = f"{FEDERATION}:{edge.basis}" if edge.relation == FEDERATION else edge.relation
        links[edge.dst].append(
            SpanLinkRecord(
                trace_id_hex=trace_id_for_task(source.task_id),
                span_id_hex=span_id_for_hub_event(source.hub_id, source.seq),
                relation=relation,
                detail=edge.detail,
            )
        )
    return {ref: tuple(records) for ref, records in links.items()}


def _root_span(
    task_id: str,
    nodes: Sequence[FederatedNode],
    hubs: Sequence[str],
    service_name: str,
) -> OtelSpanRecord:
    """Build one task root spanning its merged multi-hub lifetime."""
    return OtelSpanRecord(
        trace_id_hex=trace_id_for_task(task_id),
        span_id_hex=span_id_for_root(task_id),
        parent_span_id_hex="",
        name=task_id,
        start_ns=_nanoseconds(nodes[0].ts),
        end_ns=_nanoseconds(nodes[-1].ts),
        attributes=_attributes(
            ("service.name", service_name),
            ("synapse.events", str(len(nodes))),
            ("synapse.federated", "true"),
            ("synapse.final_status", nodes[-1].status),
            ("synapse.hubs", ",".join(hubs)),
            ("synapse.task_id", task_id),
        ),
        links=(),
        status=_span_status(nodes[-1].status),
    )


def _event_span(
    task_id: str,
    node: FederatedNode,
    links: tuple[SpanLinkRecord, ...],
    service_name: str,
    *,
    attribute_profile: OtelAttributeProfile,
) -> OtelSpanRecord:
    """Build one globally identified coordination-event point span."""
    timestamp = _nanoseconds(node.ts)
    attributes: list[tuple[str, str]] = [
        ("service.name", service_name),
        ("synapse.federated", "true"),
        ("synapse.hub_id", node.hub_id),
        ("synapse.kind", node.kind),
        ("synapse.seq", str(node.seq)),
        ("synapse.status", node.status),
        ("synapse.task_id", task_id),
    ]
    if attribute_profile is OtelAttributeProfile.DIAGNOSTIC:
        diagnostic = {
            "synapse.owner": node.owner,
            "synapse.paths": ",".join(node.paths),
            "synapse.text": node.text,
            "synapse.worktree": node.worktree,
        }
        attributes.extend((key, diagnostic[key]) for key in sorted(SENSITIVE_SPAN_ATTRIBUTES))
    return OtelSpanRecord(
        trace_id_hex=trace_id_for_task(task_id),
        span_id_hex=span_id_for_hub_event(node.hub_id, node.seq),
        parent_span_id_hex=span_id_for_root(task_id),
        name=f"{node.kind} {task_id}",
        start_ns=timestamp,
        end_ns=timestamp,
        attributes=_attributes(*attributes),
        links=links,
        status=_span_status(node.status),
    )


def _attributes(*pairs: tuple[str, str]) -> tuple[tuple[str, str], ...]:
    """Return sorted, non-empty OTel string attributes."""
    return tuple(sorted((key, value) for key, value in pairs if value))


def _span_status(recorded: str) -> str:
    """Map only Core's enforced failed terminal to OTel ``ERROR``."""
    return SPAN_STATUS_ERROR if recorded == TaskStatus.FAILED else SPAN_STATUS_UNSET


def _nanoseconds(timestamp: float) -> int:
    """Convert validated UNIX seconds to integer nanoseconds."""
    return int(timestamp * 1_000_000_000)
