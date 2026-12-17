# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — operational checks the peer mirror can prove
"""Judge participant reachability, message acknowledgement and task outcome from the mirror.

Each check reads only the mirrored rows of one configured peer within a window
(``--window``, default one hour); older evidence is history, never the current
state:

- ``participant_reachable``: a participant acted (claimed, updated, acknowledged
  mail, declared or verified an operation, …) within the window → ``ok``; else a
  message that could not reach its recipient → ``failed``; else nothing needed
  reaching → ``not_applicable``;
- ``message_acknowledged``: Core's delivery receipts, per message: a receipt whose
  latest state is expired or undelivered → ``failed``; all resolved → ``ok``; no
  receipt in the window → ``not_applicable``. Receipts still pending are counted;
- ``task_outcome``: each task with operation records whose newest record falls in
  the window is judged with the incident timeline's rules; an outcome that needs
  inquiry → ``failed``; all known (happened, or verified absent) → ``ok``; none →
  ``not_applicable``. Readiness to retry is not this check's business.

Rows are read as counts, kinds, sequences and times; payload bodies never leave.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence

from synapse_channel.federation_api.models import (
    EventKind,
    HubEvent,
)

from synapse_fleet.fleet_config import FleetConfig
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.operation_evidence import (
    OPERATION_KINDS,
    SCOPE_STOP_KINDS,
    OperationFacts,
    collect,
    effect_unknown,
)
from synapse_fleet.ops_view import FAILED, NOT_APPLICABLE, OK, UNKNOWN, Check, OpsReport
from synapse_fleet.pool_adverts import mirrored_events

DEFAULT_WINDOW_SECONDS = 3600.0
"""Default window of the mirror-based checks."""

_ACTIVITY_KINDS = frozenset(
    {
        EventKind.CLAIM,
        EventKind.RELEASE,
        EventKind.TASK_UPDATE,
        EventKind.CHECKPOINT,
        EventKind.HANDOFF,
        EventKind.LEDGER_TASK,
        EventKind.LEDGER_PROGRESS,
        EventKind.MAILBOX_WATERMARK,
        EventKind.ROLE_BINDING,
        EventKind.OPERATION_DECLARED,
        EventKind.OPERATION_OUTCOME,
        EventKind.OPERATION_VERIFIED,
        EventKind.OPERATION_ATTEMPT_ANSWERED,
        EventKind.OPERATION_SEALED,
        EventKind.OPERATION_STOPPED,
        EventKind.OPERATION_RESUMED,
        EventKind.OPERATION_STOP_ANSWERED,
        EventKind.OPERATION_STOP_READBACK,
        EventKind.OPERATION_LEVEL,
        EventKind.OPERATION_LEVEL_ANSWERED,
        EventKind.LEVEL_CRITERIA,
        EventKind.LEVEL_JUDGEMENT,
    }
)
_RESOLVED = "resolved"
_OPEN = "open"
_PENDING = "pending"


def _receipt_state(event: HubEvent) -> str | None:
    """Return a receipt row's state, as Core's attention view reads it, or ``None``."""
    delivered = event.payload.get("delivered")
    if event.kind == EventKind.DELIVERY_RECEIPT_DEFERRED or (
        event.kind == EventKind.DELIVERY_RECEIPT_IMMEDIATE and delivered is True
    ):
        return _RESOLVED
    if event.kind == EventKind.DELIVERY_RECEIPT_EXPIRED or (
        event.kind == EventKind.DELIVERY_RECEIPT_IMMEDIATE and delivered is False
    ):
        return _OPEN
    if event.kind == EventKind.DELIVERY_RECEIPT_REQUESTED:
        return _PENDING
    return None


def _latest_receipts(events: Sequence[HubEvent]) -> dict[int, tuple[str, float]]:
    """Return each message's latest receipt state and its time, keyed by message sequence.

    The latest row is the one with the highest journal sequence: the hub appends a
    receipt's transitions in order, so the sequence is the causal order. A row's
    wall-clock time can run backwards after a clock step and decides only its age.
    """
    latest: dict[int, tuple[str, float, int]] = {}
    for event in events:
        state = _receipt_state(event)
        message = event.payload.get("message_seq")
        if state is None or type(message) is not int:
            continue
        previous = latest.get(message)
        if previous is None or event.seq >= previous[2]:
            latest[message] = (state, event.ts, event.seq)
    return {message: (state, ts) for message, (state, ts, _seq) in latest.items()}


def _acknowledged(peer_id: str, events: Sequence[HubEvent], since: float) -> Check:
    """Judge the peer's delivery receipts within the window."""
    receipts = _latest_receipts(events)
    current = {m: value for m, value in receipts.items() if value[1] >= since}
    history = sum(1 for state, ts in receipts.values() if ts < since and state == _OPEN)
    if not current:
        return Check(
            "message_acknowledged",
            NOT_APPLICABLE,
            "delivery receipts",
            peer_id,
            detail="no receipt in the window",
            history=history,
        )
    newest = max(ts for _state, ts in current.values())
    open_count = sum(1 for state, _ts in current.values() if state == _OPEN)
    pending = sum(1 for state, _ts in current.values() if state == _PENDING)
    if open_count:
        return Check(
            "message_acknowledged",
            FAILED,
            "delivery receipts",
            peer_id,
            newest,
            detail=f"{open_count} message(s) expired or undelivered",
            history=history,
        )
    if pending:
        return Check(
            "message_acknowledged",
            UNKNOWN,
            "delivery receipts",
            peer_id,
            newest,
            detail=f"{pending} receipt(s) still pending",
            history=history,
        )
    return Check("message_acknowledged", OK, "delivery receipts", peer_id, newest, history=history)


def _reachable(peer_id: str, events: Sequence[HubEvent], since: float) -> Check:
    """Judge whether a participant of the peer acted, or failed to be reached, in the window."""
    activity = [event.ts for event in events if event.kind in _ACTIVITY_KINDS]
    recent = [ts for ts in activity if ts >= since]
    if recent:
        return Check("participant_reachable", OK, "participant activity", peer_id, max(recent))
    failed = [
        ts for state, ts in _latest_receipts(events).values() if state == _OPEN and ts >= since
    ]
    if failed:
        return Check(
            "participant_reachable",
            FAILED,
            "delivery receipts",
            peer_id,
            max(failed),
            detail="a message could not reach its participant and none was active",
        )
    if not activity:
        return Check(
            "participant_reachable",
            NOT_APPLICABLE,
            "participant activity",
            peer_id,
            detail="no participant of this peer has been seen",
        )
    return Check(
        "participant_reachable",
        UNKNOWN,
        "participant activity",
        peer_id,
        max(activity),
        detail="participants were seen before, but none acted or failed in the window",
    )


def _outcomes(peer_id: str, events: Sequence[HubEvent], since: float) -> Check:
    """Judge the outcomes of the peer's tasks whose newest operation record is in the window."""
    facts: dict[str, OperationFacts] = {}
    scope_rows: list[tuple[str, int, Mapping[str, object]]] = []
    newest: dict[str, float] = {}
    for event in sorted(events, key=lambda item: item.seq):
        if event.kind in SCOPE_STOP_KINDS:
            scope_rows.append((event.kind, event.seq, event.payload))
            for existing in facts.values():
                collect(event.kind, event.seq, event.payload, existing)
            continue
        task = event.payload.get("task_id")
        if not isinstance(task, str) or not task:
            continue
        task_facts: OperationFacts | None = facts.get(task)
        if task_facts is None:
            task_facts = OperationFacts()
            for kind, seq, payload in scope_rows:
                collect(kind, seq, payload, task_facts)
            facts[task] = task_facts
        collect(event.kind, event.seq, event.payload, task_facts)
        if event.kind in OPERATION_KINDS:
            newest[task] = max(newest.get(task, event.ts), event.ts)
    unknown_now: list[str] = []
    history = 0
    for task, at in newest.items():
        # The outcome check asks only whether the effect is known. A task whose effect
        # was verified absent is known even when a later claim fenced it or a retry is
        # not allowed; retry permission is the incident timeline's decision.
        if effect_unknown(facts[task]):
            if at >= since:
                unknown_now.append(task)
            else:
                history += 1
    current = [at for at in newest.values() if at >= since]
    if not current:
        return Check(
            "task_outcome",
            NOT_APPLICABLE,
            "operation records",
            peer_id,
            detail="no operation record in the window",
            history=history,
        )
    if unknown_now:
        return Check(
            "task_outcome",
            FAILED,
            "operation records",
            peer_id,
            max(current),
            detail=f"{len(unknown_now)} task(s) with an unknown outcome need inquiry",
            history=history,
        )
    return Check("task_outcome", OK, "operation records", peer_id, max(current), history=history)


def mirror_checks(
    peer_ids: Iterable[str],
    events: Iterable[HubEvent],
    *,
    now: float,
    window: float = DEFAULT_WINDOW_SECONDS,
) -> list[Check]:
    """Return the three mirror-based checks for every configured peer.

    Parameters
    ----------
    peer_ids : Iterable[str]
        The configured peers, in order.
    events : Iterable[HubEvent]
        The mirrored rows of every peer.
    now : float
        The evaluation time.
    window : float, default=DEFAULT_WINDOW_SECONDS
        Seconds of evidence that decide the current state.

    Returns
    -------
    list[Check]
        ``participant_reachable``, ``message_acknowledged`` and ``task_outcome`` per peer.
    """
    by_peer: Mapping[str, list[HubEvent]] = defaultdict(list)
    for event in events:
        by_peer[event.hub_id].append(event)
    since = now - window
    checks: list[Check] = []
    for peer_id in peer_ids:
        rows = by_peer.get(peer_id, [])
        checks.extend(
            (
                _reachable(peer_id, rows, since),
                _acknowledged(peer_id, rows, since),
                _outcomes(peer_id, rows, since),
            )
        )
    return checks


def with_mirror_checks(
    report: OpsReport, config: FleetConfig, *, window: float = DEFAULT_WINDOW_SECONDS
) -> OpsReport:
    """Return ``report`` with the mirror-based checks of every configured peer added.

    Parameters
    ----------
    report : OpsReport
        The status-based report.
    config : FleetConfig
        Validated Fleet configuration (state directory and peers).
    window : float, default=DEFAULT_WINDOW_SECONDS
        Seconds of evidence that decide the current state.

    Returns
    -------
    OpsReport
        The same report with three more checks per peer; an unreadable mirror makes
        them ``unknown`` with the reason.

    Raises
    ------
    ValueError
        When ``window`` is not a positive finite number.
    """
    if not window > 0 or window == float("inf"):
        raise ValueError("the window must be a positive finite number")
    peers = [peer.peer_id for peer in config.peers]
    try:
        checks = mirror_checks(
            peers, mirrored_events(config.state_dir), now=report.generated_at, window=window
        )
    except (JournalIntegrityError, OSError) as exc:
        reason = f"the mirror could not be read: {type(exc).__name__}"
        checks = [
            Check(name, UNKNOWN, "peer mirror", peer_id, detail=reason)
            for peer_id in peers
            for name in ("participant_reachable", "message_acknowledged", "task_outcome")
        ]
    return OpsReport(report.generated_at, report.local_id, (*report.checks, *checks))
