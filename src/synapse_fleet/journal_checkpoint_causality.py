# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — causal-graph anchor reduction for journal checkpoints
"""Preserve exact Core observed-board causality and cycle detection across pruning."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Mapping

from synapse_channel.federation_api.evidence import (
    TASK_CAUSAL_PARENT_FIELD,
    parse_task_causal_parent,
)
from synapse_channel.federation_api.models import (
    HubEvent,
)
from synapse_channel.federation_api.peers import (
    fold_observed_state,
)

EventIdentity = tuple[str, int]
"""Globally unique ``(hub_id, seq)`` identity of one hub event."""


def _task_id(event: HubEvent) -> str:
    """Return one board event's stripped task identifier."""
    return str(event.payload.get("task_id", "")).strip()


def _event_fingerprint(
    event: HubEvent,
    cache: dict[EventIdentity, str],
) -> str:
    """Compute and cache Core's canonical event fingerprint via the public fold API."""
    cached = cache.get(event.identity)
    if cached is not None:
        return cached
    task_id = _task_id(event)
    fingerprint = fold_observed_state((event,)).board_provenance[task_id].event_fingerprint
    cache[event.identity] = fingerprint
    return fingerprint


def _verified_explicit_parents(
    task_id: str,
    task_events: Iterable[HubEvent],
    all_board_events: Mapping[EventIdentity, HubEvent],
    fingerprint_cache: dict[EventIdentity, str],
) -> dict[EventIdentity, EventIdentity]:
    """Return verified same-task explicit parent edges matching Core's fold rules."""
    verified: dict[EventIdentity, EventIdentity] = {}
    for event in task_events:
        try:
            parent = parse_task_causal_parent(event.payload.get(TASK_CAUSAL_PARENT_FIELD))
        except ValueError:
            continue
        if parent is None:
            continue
        target = all_board_events.get(parent.identity)
        if target is None or _task_id(target) != task_id or target.identity == event.identity:
            continue
        if _event_fingerprint(target, fingerprint_cache) != parent.event_fingerprint:
            continue
        verified[event.identity] = target.identity
    return verified


def _parent_graph_has_cycle(
    task_events: Iterable[HubEvent],
    verified_explicit: Mapping[EventIdentity, EventIdentity],
) -> bool:
    """Detect any directed cycle in the combined same-hub and explicit parent graph."""
    identities = {event.identity for event in task_events}
    parents: dict[EventIdentity, set[EventIdentity]] = {identity: set() for identity in identities}
    by_hub: dict[str, list[HubEvent]] = {}
    for event in task_events:
        by_hub.setdefault(event.hub_id, []).append(event)
    for local_events in by_hub.values():
        ordered = sorted(local_events, key=lambda item: item.seq)
        for previous, current in zip(ordered, ordered[1:], strict=False):
            parents[current.identity].add(previous.identity)
    for child, target in verified_explicit.items():
        parents[child].add(target)

    inbound = {identity: 0 for identity in parents}
    for task_parents in parents.values():
        for parent in task_parents:
            inbound[parent] += 1
    ready = [identity for identity, count in inbound.items() if count == 0]
    consumed = 0
    while ready:
        identity = ready.pop()
        consumed += 1
        for parent in parents[identity]:
            inbound[parent] -= 1
            if inbound[parent] == 0:
                ready.append(parent)
    return consumed != len(inbound)


def _shortest_compressed_cycle(
    verified_explicit: Mapping[EventIdentity, EventIdentity],
) -> tuple[EventIdentity, ...]:
    """Return the globally unique shortest elementary cycle over explicit parent edges.

    Every directed cycle in Core's task-parent graph must use at least one
    verified explicit edge ``u -> target``, followed by zero or more same-hub
    predecessor steps to the next explicit-edge source ``v`` with
    ``v.hub_id == target.hub_id`` and ``v.seq <= target.seq``. Searching the
    compressed graph over explicit-edge sources in canonical order yields a
    unique minimum-length, lexicographically smallest elementary cycle that is
    strictly idempotent under re-checkpointing.
    """
    nodes = sorted(verified_explicit)
    adjacency: dict[EventIdentity, tuple[EventIdentity, ...]] = {}
    for source in nodes:
        target_hub, target_seq = verified_explicit[source]
        adjacency[source] = tuple(
            candidate
            for candidate in nodes
            if candidate[0] == target_hub and candidate[1] <= target_seq
        )

    best: tuple[EventIdentity, ...] = ()
    for start in nodes:
        if best and len(best) == 1:
            break
        limit = len(best) if best else None
        parent_of: dict[EventIdentity, EventIdentity | None] = {start: None}
        depth_of: dict[EventIdentity, int] = {start: 1}
        queue: deque[EventIdentity] = deque([start])
        found: tuple[EventIdentity, ...] | None = None
        while queue and found is None:
            current = queue.popleft()
            depth = depth_of[current]
            if limit is not None and depth >= limit:
                break
            for nxt in adjacency[current]:
                if nxt < start:
                    continue
                if nxt == start:
                    path: list[EventIdentity] = [current]
                    cursor = parent_of[current]
                    while cursor is not None:
                        path.append(cursor)
                        cursor = parent_of[cursor]
                    path.reverse()
                    found = tuple(path)
                    break
                if nxt not in parent_of:
                    parent_of[nxt] = current
                    depth_of[nxt] = depth + 1
                    queue.append(nxt)
        if found is not None and (not best or (len(found), found) < (len(best), best)):
            best = found
    return best


def select_board_anchors(
    board_events: Mapping[EventIdentity, HubEvent],
    board_heads: Mapping[tuple[str, str], HubEvent],
) -> dict[EventIdentity, HubEvent]:
    """Select the minimal idempotent board anchors preserving Core fold semantics.

    Parameters
    ----------
    board_events : Mapping[EventIdentity, HubEvent]
        All ``ledger_task`` events keyed by ``(hub_id, seq)``.
    board_heads : Mapping[tuple[str, str], HubEvent]
        Latest ``ledger_task`` event per ``(hub_id, task_id)``.

    Returns
    -------
    dict[EventIdentity, HubEvent]
        Retained board events keyed by ``(hub_id, seq)``: every per-hub task
        head, its transitive explicit-parent closure, the canonical suppressing
        bridge for any hub head suppressed by an intermediate same-hub event,
        and a minimal canonical cycle witness whenever a task's full causal
        graph contains a cycle.
    """
    retained: dict[EventIdentity, HubEvent] = {
        event.identity: event for event in board_heads.values()
    }
    pending = list(retained.values())
    while pending:
        event = pending.pop()
        try:
            parent = parse_task_causal_parent(event.payload.get(TASK_CAUSAL_PARENT_FIELD))
        except ValueError:
            continue
        if parent is None or parent.identity in retained:
            continue
        parent_event = board_events.get(parent.identity)
        if parent_event is not None:
            retained[parent.identity] = parent_event
            pending.append(parent_event)

    by_task: dict[str, list[HubEvent]] = {}
    for event in board_events.values():
        by_task.setdefault(_task_id(event), []).append(event)

    heads_by_task: dict[str, list[HubEvent]] = {}
    for (_hub_id, task_id), head in board_heads.items():
        heads_by_task.setdefault(task_id, []).append(head)

    fingerprint_cache: dict[EventIdentity, str] = {}
    for task_id, task_events in sorted(by_task.items()):
        verified_explicit = _verified_explicit_parents(
            task_id,
            task_events,
            board_events,
            fingerprint_cache,
        )
        if not verified_explicit:
            continue
        if _parent_graph_has_cycle(task_events, verified_explicit):
            retained_task = [event for event in task_events if event.identity in retained]
            retained_explicit = {
                child: target
                for child, target in verified_explicit.items()
                if child in retained and target in retained
            }
            if not _parent_graph_has_cycle(retained_task, retained_explicit):
                cycle = _shortest_compressed_cycle(verified_explicit)
                for node in cycle:
                    retained[node] = board_events[node]
                    target = verified_explicit[node]
                    retained[target] = board_events[target]
            continue

        suppressed_by: dict[EventIdentity, list[EventIdentity]] = {}
        for child, target in verified_explicit.items():
            suppressed_by.setdefault(target, []).append(child)
        for head in heads_by_task.get(task_id, ()):
            suppressors = suppressed_by.get(head.identity)
            if not suppressors:
                continue
            if any(child in retained for child in suppressors):
                continue
            bridge = max(suppressors)
            retained[bridge] = board_events[bridge]

    return retained
