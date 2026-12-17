# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — read-only incident timeline
"""Answer retry, staleness, and recovery questions from durable records.

The command reads one event journal and, when asked, one peer-journal state
directory. An optional second event journal confirms the tail. It does not
mutate, retry, prune, or create keys. An unknown or contradictory record is
``UNKNOWN_INQUIRE`` and is never called safe. A second journal keeps that
verdict unless both journals show the same tail and both say they were
connected. The same path, a symlink, or a hard link is refused. A separate
copy of the bytes is a different file and does not prove a second host.
"""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from synapse_channel.federation_api.models import (
    EventKind,
)
from synapse_channel.federation_api.receipts import (
    RowMacKey,
    RowMacRing,
    load_or_create_row_mac_key,
    row_mac_key_path,
)
from synapse_channel.federation_api.records import (
    iter_record_source,
    utc_event_time,
)

from synapse_fleet.authority_profile import decide_authority
from synapse_fleet.incident_verdicts import ALREADY_HAPPENED as ALREADY_HAPPENED
from synapse_fleet.incident_verdicts import SAFE_TO_RETRY as SAFE_TO_RETRY
from synapse_fleet.incident_verdicts import STALE_NODE as STALE_NODE
from synapse_fleet.incident_verdicts import UNKNOWN_INQUIRE as UNKNOWN_INQUIRE
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_snapshot import (
    PRUNE_PENDING_STATUS,
    SEAL_PENDING_STATUS,
    read_mirror_reports,
)
from synapse_fleet.operation_evidence import (
    CLAIM_KIND,
    OPERATION_KINDS,
    SCOPE_STOP_KINDS,
    OperationFacts,
    PeerView,
)
from synapse_fleet.operation_evidence import collect as collect_operation
from synapse_fleet.operation_evidence import decide as decide_operations
from synapse_fleet.recovery_adapter import (
    assess_deployment,
    assess_migration,
    assess_published_commit,
)

RowAuthenticator = RowMacKey | RowMacRing
"""A hub's single row-authentication key or, since Core 0.99.69, its rotation ring."""


@dataclass(frozen=True)
class TimelineEvent:
    """One payload-free row from the event journal.

    Attributes
    ----------
    seq : int
        Journal sequence.
    iso_time : str
        UTC time of the event.
    kind : str
        Event kind tag.
    hub : str
        Peer hub named by the event, or empty when the event names none.
    task_id : str
        Task named by the event, or empty when the event names none.
    owner : str, default=""
        Claim owner recorded on a sidecar ``release`` row, or empty otherwise.
    via : str, default=""
        Release connection recorded on a sidecar ``release`` row, or empty otherwise.
    """

    seq: int
    iso_time: str
    kind: str
    hub: str
    task_id: str
    owner: str = ""
    via: str = ""


@dataclass(frozen=True)
class TaskVerdict:
    """One verdict and the evidence row it rests on.

    Attributes
    ----------
    task_id : str
        Task the verdict covers.
    verdict : str
        One of the four fixed verdict names.
    evidence_seq : int | None
        Sequence of the evidence event, when the journal has one.
    evidence : str
        What was read. This text does not include the event payload.
    """

    task_id: str
    verdict: str
    evidence_seq: int | None
    evidence: str


@dataclass(frozen=True)
class IncidentTimeline:
    """Ordered events and one verdict for each task."""

    events: tuple[TimelineEvent, ...]
    verdicts: tuple[TaskVerdict, ...]


@dataclass
class _Facts:
    """Evidence gathered for one task. Problems block every positive verdict."""

    recoveries: list[tuple[int, bool, str]] = field(default_factory=list)
    cursors: list[tuple[int, int, int]] = field(default_factory=list)
    authority: list[tuple[int, bool, str]] = field(default_factory=list)
    budgets: list[tuple[int, int]] = field(default_factory=list)
    problems: list[tuple[int, str]] = field(default_factory=list)
    operations: OperationFacts = field(default_factory=OperationFacts)


def _plain(payload: dict[str, object], key: str, seq: int, facts: _Facts) -> str | None:
    """Return a non-empty string field, or record that the field is unusable."""
    if key not in payload:
        return None
    value = payload[key]
    if isinstance(value, str) and value:
        return value
    facts.problems.append((seq, f"{key} is not a plain string"))
    return None


def _whole(payload: dict[str, object], key: str, seq: int, facts: _Facts) -> int | None:
    """Return a nonnegative integer field, or record that the field is unusable."""
    if key not in payload:
        return None
    value = payload[key]
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        facts.problems.append((seq, f"{key} is not a nonnegative integer"))
        return None
    return value


def _flag(payload: dict[str, object], key: str, seq: int, facts: _Facts) -> bool | None:
    """Return a boolean field. Absence is not false, and a wrong type is a problem."""
    if key not in payload:
        facts.problems.append((seq, f"{key} is absent"))
        return None
    value = payload[key]
    if isinstance(value, bool):
        return value
    facts.problems.append((seq, f"{key} is not a boolean"))
    return None


def _recover(payload: dict[str, object], seq: int, facts: _Facts) -> None:
    """Ask the existing recovery adapters and keep only their observed flag."""
    root = _plain(payload, "deployment_root", seq, facts)
    if root is not None:
        try:
            assessment = assess_deployment(root)
        except ValueError:
            facts.problems.append((seq, "deployment evidence cannot be read"))
        else:
            facts.recoveries.append((seq, assessment.observed, assessment.evidence_source))
    repository = _plain(payload, "commit_repository", seq, facts)
    revision = _plain(payload, "commit_revision", seq, facts)
    if repository is not None and revision is not None:
        try:
            assessment = assess_published_commit(repository, revision)
        except ValueError:
            facts.problems.append((seq, "commit evidence cannot be read"))
        else:
            facts.recoveries.append((seq, assessment.observed, assessment.evidence_source))
    database = _plain(payload, "migration_database", seq, facts)
    migration = _plain(payload, "migration_id", seq, facts)
    if database is not None and migration is not None:
        try:
            assessment = assess_migration(database, migration)
        except ValueError:
            facts.problems.append((seq, "migration evidence cannot be read"))
        else:
            facts.recoveries.append((seq, assessment.observed, assessment.evidence_source))


def _authority(payload: dict[str, object], seq: int, facts: _Facts) -> None:
    """Compare a recorded snapshot epoch with its fence. Do not invent either."""
    if "snapshot_epoch" not in payload and "fence_epoch" not in payload:
        return
    snapshot = _whole(payload, "snapshot_epoch", seq, facts)
    fence = _whole(payload, "fence_epoch", seq, facts)
    if snapshot is None or fence is None:
        facts.problems.append((seq, "authority epochs are incomplete"))
        return
    operation = _plain(payload, "operation", seq, facts) or "claim"
    partitioned = _flag(payload, "partitioned", seq, facts)
    offline = _flag(payload, "offline", seq, facts)
    if partitioned is None or offline is None:
        return
    try:
        decision = decide_authority(
            operation,
            snapshot_epoch=snapshot,
            fence_epoch=fence,
            partitioned=partitioned,
            offline=offline,
        )
    except ValueError:
        facts.problems.append((seq, "authority evidence cannot be read"))
        return
    facts.authority.append((seq, decision.may_decide, decision.reason))


def _cursor_pair(payload: dict[str, object], seq: int, facts: _Facts) -> None:
    """Record a cursor and tail only when the event names both."""
    if "cursor" not in payload and "tail" not in payload:
        return
    cursor = _whole(payload, "cursor", seq, facts)
    tail = _whole(payload, "tail", seq, facts)
    if cursor is None or tail is None:
        facts.problems.append((seq, "cursor and tail are incomplete"))
        return
    facts.cursors.append((seq, cursor, tail))


def _budget(payload: dict[str, object], seq: int, facts: _Facts) -> None:
    """Record a budget remainder. Absence is not treated as exhaustion."""
    if "budget_remaining" not in payload:
        return
    remaining = _whole(payload, "budget_remaining", seq, facts)
    if remaining is None:
        return
    facts.budgets.append((seq, remaining))


def _peer_cursor(state_dir: Path, hub: str, facts: _Facts) -> None:
    """Read one peer journal, changing nothing. A cursor behind the tail is stale evidence."""
    try:
        reports = read_mirror_reports(state_dir, (hub,)).reports
    except (JournalIntegrityError, OSError, ValueError):
        reports = None
    if reports is None:
        facts.problems.append((0, f"peer journal for {hub} cannot be read"))
        return
    report = reports[hub]
    if report.status in {PRUNE_PENDING_STATUS, SEAL_PENDING_STATUS}:
        facts.problems.append((0, f"peer journal for {hub}: {report.detail}"))
        return
    if report.cursor is None or report.tail is None:
        facts.problems.append((0, f"peer journal for {hub} has no cursor and tail"))
        return
    if report.cursor == 0 and report.tail == 0 and not report.event_count:
        facts.problems.append((0, f"peer journal for {hub} is not initialised"))
        return
    facts.cursors.append((0, report.cursor, report.tail))


def resolve_row_mac_key(journal: Path, key_file: Path | None = None) -> RowAuthenticator | None:
    """Return the row-authentication key that opens ``journal``, or ``None``.

    Parameters
    ----------
    journal : Path
        Event-journal database.
    key_file : Path | None, default=None
        Operator-named key. Without one, the hub's own ``<journal>.rowmac.key``
        is used when it exists; a journal whose rows carry MACs and has no key
        is then refused by the reader.

    Returns
    -------
    RowAuthenticator | None
        The loaded key, or ``None`` when no key file is named and none sits
        beside the journal.

    Raises
    ------
    ValueError
        The named key is missing, or the key in use is not owner-only or is
        malformed. No key is created.
    """
    path = key_file if key_file is not None else row_mac_key_path(journal)
    if key_file is None and not (path.exists() or path.is_symlink()):
        return None
    return load_or_create_row_mac_key(path, current_max_seq=0, log_has_macs=True)


def _single_line_token(value: object) -> str:
    """Return a non-empty printable string without whitespace, or empty."""
    if not isinstance(value, str) or not value:
        return ""
    if not value.isprintable() or any(ch.isspace() for ch in value):
        return ""
    return value


def _release_attribution(kind: str, payload: Mapping[str, object]) -> tuple[str, str]:
    """Return ``(owner, via)`` for a sidecar ``release`` row, or empty strings.

    Core writes only ``task_id`` on an owner-socket release and adds ``owner``
    and ``via`` when a ``<seat>-release`` sidecar releases the claim. Any row
    without a valid ``via`` — including non-release rows and owner-socket
    releases — keeps empty attribution so today's rendering stays unchanged.
    """
    if kind != EventKind.RELEASE:
        return "", ""
    via = _single_line_token(payload.get("via"))
    if not via:
        return "", ""
    return _single_line_token(payload.get("owner")), via


def _load(path: Path, task: str | None, row_mac: RowAuthenticator | None) -> list[TimelineEvent]:
    """Read the journal once. Payload bodies are not copied into the rows."""
    source = iter_record_source(path, row_mac=row_mac)
    rows: list[TimelineEvent] = []
    try:
        for item in source:
            event = item.event
            payload = event.payload
            task_id = payload.get("task_id")
            named = task_id if isinstance(task_id, str) else ""
            if task is not None and named != task:
                continue
            hub = payload.get("hub")
            owner, via = _release_attribution(event.kind, payload)
            rows.append(
                TimelineEvent(
                    event.seq,
                    utc_event_time(event.ts).isoformat(),
                    event.kind,
                    hub if isinstance(hub, str) else "",
                    named,
                    owner=owner,
                    via=via,
                )
            )
    finally:
        source.close()
    return rows


def _facts_for(
    path: Path,
    events: list[TimelineEvent],
    task_id: str,
    state_dir: Path | None,
    row_mac: RowAuthenticator | None,
    peer_id: str | None = None,
) -> _Facts:
    """Re-read one task's evidence fields. The rendered row still has no payload."""
    facts = _Facts()
    wanted = {event.seq for event in events if event.task_id == task_id}
    source = iter_record_source(path, row_mac=row_mac)
    hubs: set[str] = set()
    try:
        for item in source:
            event = item.event
            if event.kind in SCOPE_STOP_KINDS:
                collect_operation(event.kind, event.seq, event.payload, facts.operations)
                continue
            if event.seq not in wanted:
                continue
            payload = event.payload
            if event.kind in OPERATION_KINDS or event.kind == CLAIM_KIND:
                collect_operation(event.kind, event.seq, payload, facts.operations)
            if event.kind not in OPERATION_KINDS:
                _recover(payload, event.seq, facts)
                _authority(payload, event.seq, facts)
                _cursor_pair(payload, event.seq, facts)
                _budget(payload, event.seq, facts)
            hub = payload.get("hub")
            if isinstance(hub, str) and hub:
                hubs.add(hub)
    finally:
        source.close()
    if peer_id is not None:
        hubs.add(peer_id)
    if state_dir is not None:
        for hub in sorted(hubs):
            _peer_cursor(state_dir, hub, facts)
    return facts


def _decide_operations(task_id: str, facts: _Facts) -> TaskVerdict | None:
    """Apply the operation-record task rule, or return ``None`` without records."""
    other = [(seq, text) for seq, text in facts.problems if seq]
    if other and facts.operations.present:
        seq, text = other[0]
        return TaskVerdict(task_id, UNKNOWN_INQUIRE, seq, text)
    peer = PeerView(
        cursors=tuple((cursor, tail) for seq, cursor, tail in facts.cursors if seq == 0),
        problem=next((text for seq, text in facts.problems if seq == 0), None),
    )
    decided = decide_operations(facts.operations, peer)
    if decided is None:
        return None
    verdict, evidence_seq, evidence = decided
    return TaskVerdict(task_id, verdict, evidence_seq, evidence)


def _decide(task_id: str, facts: _Facts) -> TaskVerdict:
    """Apply the fixed order. Unknown never falls through to safe."""
    from_operations = _decide_operations(task_id, facts)
    if from_operations is not None:
        return from_operations
    if facts.problems:
        seq, text = facts.problems[0]
        return TaskVerdict(task_id, UNKNOWN_INQUIRE, seq or None, text)
    observed = {item[1] for item in facts.recoveries}
    if len(observed) > 1:
        return TaskVerdict(
            task_id,
            UNKNOWN_INQUIRE,
            facts.recoveries[0][0],
            "recovery assessments disagree",
        )
    if observed == {True}:
        seq, _flag, source = facts.recoveries[-1]
        return TaskVerdict(task_id, ALREADY_HAPPENED, seq, f"recovery observed {source}")
    behind = [item for item in facts.cursors if item[1] < item[2]]
    ahead = [item for item in facts.cursors if item[1] > item[2]]
    if ahead:
        seq, cursor, tail = ahead[0]
        return TaskVerdict(
            task_id,
            UNKNOWN_INQUIRE,
            seq or None,
            f"cursor {cursor} is ahead of tail {tail}",
        )
    if behind:
        seq, cursor, tail = behind[0]
        return TaskVerdict(
            task_id,
            STALE_NODE,
            seq or None,
            f"cursor {cursor} is behind tail {tail}",
        )
    refused = [item for item in facts.authority if not item[1]]
    exhausted = [item for item in facts.budgets if item[1] == 0]
    peer_fresh = [item for item in facts.cursors if item[0] == 0 and item[1] == item[2]]
    allowed = [item for item in facts.authority if item[1]]
    not_observed = observed == {False} and bool(facts.recoveries)
    if not_observed and allowed and not refused and not exhausted:
        if peer_fresh:
            seq = facts.recoveries[-1][0]
            return TaskVerdict(
                task_id,
                SAFE_TO_RETRY,
                seq,
                "recovery was not observed; authority may decide; cursor equals tail",
            )
        return TaskVerdict(
            task_id,
            UNKNOWN_INQUIRE,
            facts.recoveries[-1][0],
            "peer freshness not checked",
        )
    if refused:
        seq, _allowed, reason = refused[0]
        return TaskVerdict(task_id, UNKNOWN_INQUIRE, seq, f"authority refused: {reason}")
    if exhausted:
        return TaskVerdict(task_id, UNKNOWN_INQUIRE, exhausted[0][0], "budget remaining is 0")
    if not facts.recoveries:
        return TaskVerdict(task_id, UNKNOWN_INQUIRE, None, "no recovery assessment for this task")
    return TaskVerdict(task_id, UNKNOWN_INQUIRE, None, "evidence does not support a retry")


def _last_tail(
    path: Path, task_id: str, row_mac: RowAuthenticator | None
) -> tuple[int | None, bool]:
    """Return one task's latest tail and whether that record says it was connected.

    Connected means the tail-bearing record sets ``partitioned`` and
    ``offline`` to false, and no later record for the task signals a partition
    or offline state. Normal lifecycle rows that carry neither ``tail`` nor
    connectivity flags leave an earlier confirmed tail intact; an explicit
    malformed ``tail`` resets the tail to unknown and disconnected. The
    rendered timeline does not receive the payload.

    Parameters
    ----------
    path : Path
        Existing event-journal database.
    task_id : str
        Task whose latest record is read.
    row_mac : RowAuthenticator | None
        Optional row-authentication key for the journal.

    Returns
    -------
    tuple[int | None, bool]
        The latest usable tail, and whether that record was connected.
    """
    tail: int | None = None
    connected = False
    source = iter_record_source(path, row_mac=row_mac)
    try:
        for item in source:
            payload = item.event.payload
            named = payload.get("task_id")
            if not isinstance(named, str) or named != task_id:
                continue
            if "tail" not in payload:
                if ("partitioned" in payload or "offline" in payload) and not (
                    payload.get("partitioned") is False and payload.get("offline") is False
                ):
                    connected = False
                continue
            raw_tail = payload["tail"]
            if isinstance(raw_tail, bool) or not isinstance(raw_tail, int) or raw_tail < 0:
                tail = None
                connected = False
                continue
            tail = raw_tail
            connected = payload.get("partitioned") is False and payload.get("offline") is False
    finally:
        source.close()
    return tail, connected


def _confirm_second_journal(
    verdict: TaskVerdict,
    primary: tuple[Path, RowAuthenticator | None],
    second: tuple[Path, RowAuthenticator | None],
) -> TaskVerdict:
    """Keep a verdict only when both journals show the same connected tail.

    Parameters
    ----------
    verdict : TaskVerdict
        Verdict already decided from the primary journal.
    primary : tuple[Path, RowAuthenticator | None]
        Primary event journal and the key that opens it.
    second : tuple[Path, RowAuthenticator | None]
        Second event journal and its key. It is read and not written.

    Returns
    -------
    TaskVerdict
        ``verdict`` when both latest tails match and both records were
        connected. Otherwise ``UNKNOWN_INQUIRE``.
    """
    left_tail, left_connected = _last_tail(primary[0], verdict.task_id, primary[1])
    right_tail, right_connected = _last_tail(second[0], verdict.task_id, second[1])
    if (
        left_tail is None
        or right_tail is None
        or left_tail != right_tail
        or not left_connected
        or not right_connected
    ):
        return TaskVerdict(
            verdict.task_id,
            UNKNOWN_INQUIRE,
            verdict.evidence_seq,
            "the two journals do not show the same connected tail",
        )
    return verdict


def build_incident_timeline(
    journal: Path,
    *,
    task: str | None = None,
    since: int | None = None,
    state_dir: Path | None = None,
    second_journal: Path | None = None,
    row_mac_key: Path | None = None,
    second_row_mac_key: Path | None = None,
    peer_id: str | None = None,
) -> IncidentTimeline:
    """Build one timeline and the verdict for every selected task.

    Parameters
    ----------
    journal : Path
        Existing event-journal database. Printed events come from this file.
    task : str | None, default=None
        Keep only events whose ``task_id`` equals this value.
    since : int | None, default=None
        Inclusive sequence floor for the rendered events. Verdicts still use
        every record of each task that remains visible.
    state_dir : Path | None, default=None
        Peer-journal state directory. A retry is called safe only when this
        directory shows a peer cursor equal to its tail.
    second_journal : Path | None, default=None
        Optional second event journal. When present, a verdict stands only
        when both journals show the same tail and both say they were
        connected. The same path, a symlink, or a hard link is refused. A
        separate copy of the bytes is a different file and does not prove a
        second host. The second file is not printed and is not written.
    row_mac_key : Path | None, default=None
        Row-authentication key of the first journal. Without it, that hub's
        own ``<journal>.rowmac.key`` is used when it exists (see
        :func:`resolve_row_mac_key`).
    second_row_mac_key : Path | None, default=None
        Row-authentication key of the second journal, resolved the same way.
    peer_id : str | None, default=None
        The hub's peer id in ``state_dir``. A Core hub's rows do not name their
        hub, so its freshness is read only when the peer is named here.

    Returns
    -------
    IncidentTimeline
        Payload-free rows and one verdict per task.

    Raises
    ------
    ValueError
        The sequence floor is not a nonnegative integer, a journal cannot be
        read, a named row key cannot be loaded, or a second row key is named
        without a second journal.
    """
    if since is not None and (isinstance(since, bool) or not isinstance(since, int) or since < 0):
        raise ValueError("since must be a nonnegative integer")
    if task is not None and not task:
        raise ValueError("task must be a non-empty string")
    if not journal.is_file():
        raise ValueError("existing event journal is required")
    if second_journal is not None and not second_journal.is_file():
        raise ValueError("existing second event journal is required")
    if second_journal is not None and os.path.samefile(journal, second_journal):
        raise ValueError("the second journal must be a different file")
    if second_journal is None and second_row_mac_key is not None:
        raise ValueError("a second row key needs a second journal")
    if peer_id is not None and (not peer_id or state_dir is None):
        raise ValueError("a peer id is a non-empty name and needs a state directory")
    primary_key = resolve_row_mac_key(journal, row_mac_key)
    second_key = (
        None if second_journal is None else resolve_row_mac_key(second_journal, second_row_mac_key)
    )
    rows = _load(journal, task, primary_key)
    events = tuple(row for row in rows if since is None or row.seq >= since)
    task_ids = sorted({event.task_id for event in events})
    verdicts: tuple[TaskVerdict, ...]
    if not task_ids:
        label = task or ""
        verdicts = (TaskVerdict(label, UNKNOWN_INQUIRE, None, "no events for this selection"),)
        return IncidentTimeline(events, verdicts)
    decided = tuple(
        _decide(task_id, _facts_for(journal, rows, task_id, state_dir, primary_key, peer_id))
        for task_id in task_ids
    )
    if second_journal is not None:
        decided = tuple(
            _confirm_second_journal(verdict, (journal, primary_key), (second_journal, second_key))
            for verdict in decided
        )
    return IncidentTimeline(events, decided)


def _event_to_json(event: TimelineEvent) -> dict[str, object]:
    """Return one timeline event as JSON-ready fields, adding release attribution only when set."""
    row: dict[str, object] = {
        "seq": event.seq,
        "iso_time": event.iso_time,
        "kind": event.kind,
        "hub": event.hub,
        "task_id": event.task_id,
    }
    if event.via:
        if event.owner:
            row["owner"] = event.owner
        row["via"] = event.via
    return row


def timeline_to_json(report: IncidentTimeline) -> dict[str, object]:
    """Return the timeline as plain JSON-ready values."""
    return {
        "events": [_event_to_json(event) for event in report.events],
        "verdicts": [
            {
                "task_id": verdict.task_id,
                "verdict": verdict.verdict,
                "evidence_seq": verdict.evidence_seq,
                "evidence": verdict.evidence,
            }
            for verdict in report.verdicts
        ],
    }


def render_timeline(report: IncidentTimeline) -> str:
    """Render the timeline and its verdicts without event payloads."""
    lines = ["Incident timeline"]
    if not report.events:
        lines.append("Events: none")
    for event in report.events:
        hub = event.hub or "-"
        task = event.task_id or "-"
        line = f"{event.seq} {event.iso_time} {event.kind} hub={hub} task={task}"
        if event.via:
            if event.owner:
                line = f"{line} owner={event.owner} via={event.via}"
            else:
                line = f"{line} via={event.via}"
        lines.append(line)
    lines.append("Verdicts")
    for verdict in iter_verdicts(report):
        seq = "-" if verdict.evidence_seq is None else str(verdict.evidence_seq)
        lines.append(f"{verdict.task_id or '-'} {verdict.verdict} evidence_seq={seq}")
        lines.append(f"  {verdict.evidence}")
    return "\n".join(lines)


def iter_verdicts(report: IncidentTimeline) -> Iterator[TaskVerdict]:
    """Yield verdicts in task order."""
    yield from report.verdicts
