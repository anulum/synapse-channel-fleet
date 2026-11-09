# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — operation records read back from a hub journal
"""Answer the recovery question from a Core hub's operation records.

A Core hub (``operation_record``) journals, per claimed task, the operations
declared on it (``operation_declared``), their outcomes (``operation_outcome``)
and their verifications (``operation_verified``). This module reads those rows
and applies the task rule of the recovery console design (rev 2):

* any verification with effect ``observed`` and result ``verified`` makes the
  task ``ALREADY_HAPPENED``; a partial effect on another operation, a later
  fence or a budget does not undo it;
* ``observed`` and ``verified`` together with ``absent`` on the same operation
  is a disagreement, ``UNKNOWN_INQUIRE``;
* an effect that is present but not the requested result, an effect that could
  not be observed, or a declaration without a verification is
  ``UNKNOWN_INQUIRE``;
* only when every declared operation was verified ``absent`` can the task be
  retried: the declaration's ``snapshot_epoch`` must not be below a later claim
  epoch on the task, the declared budget must not be zero (an omitted budget is
  not zero), and the peer cursor must equal its tail.

Outcome rows are shown in the timeline but decide nothing: an exit is not an
effect. Malformed operation rows make the task ``UNKNOWN_INQUIRE``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from synapse_fleet.incident_verdicts import (
    ALREADY_HAPPENED,
    SAFE_TO_RETRY,
    STALE_NODE,
    UNKNOWN_INQUIRE,
)

OPERATION_DECLARED = "operation_declared"
OPERATION_OUTCOME = "operation_outcome"
OPERATION_VERIFIED = "operation_verified"
OPERATION_KINDS = frozenset({OPERATION_DECLARED, OPERATION_OUTCOME, OPERATION_VERIFIED})
CLAIM_KIND = "claim"
FRESHNESS_NOT_CHECKED = "peer freshness not checked"
"""Evidence of a task whose effect was verified absent, judged without the peer's freshness."""


@dataclass
class _Operation:
    """Everything the journal says about one operation of the task."""

    declared_seq: int | None = None
    snapshot_epoch: int | None = None
    budget: int | None = None
    verified: list[tuple[int, str, str]] = field(default_factory=list)
    partial: list[int] = field(default_factory=list)
    absent: list[int] = field(default_factory=list)
    unknown: list[int] = field(default_factory=list)

    @property
    def checked(self) -> bool:
        """Return whether any verification row exists for the operation."""
        return bool(self.verified or self.partial or self.absent or self.unknown)


@dataclass
class OperationFacts:
    """Operation evidence for one task, gathered row by row."""

    operations: dict[str, _Operation] = field(default_factory=dict)
    claim_epochs: list[int] = field(default_factory=list)
    malformed: list[tuple[int, str]] = field(default_factory=list)

    @property
    def present(self) -> bool:
        """Return whether the task has any operation record."""
        return bool(self.operations or self.malformed)


@dataclass(frozen=True)
class PeerView:
    """What the follower's peer journal says, as the timeline already reads it.

    Attributes
    ----------
    cursors : tuple[tuple[int, int], ...]
        ``(cursor, tail)`` pairs read from the peer journal.
    problem : str or None
        Why the peer journal could not be read, if it could not.
    """

    cursors: tuple[tuple[int, int], ...] = ()
    problem: str | None = None


def _epoch(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def collect(kind: str, seq: int, payload: Mapping[str, object], facts: OperationFacts) -> None:
    """Add one journal row of the task to its operation evidence.

    Parameters
    ----------
    kind : str
        Event kind of the row.
    seq : int
        Journal sequence of the row.
    payload : Mapping[str, object]
        The row's payload.
    facts : OperationFacts
        The task's evidence so far.
    """
    if kind == CLAIM_KIND:
        epoch = _epoch(payload.get("epoch"))
        if epoch:
            facts.claim_epochs.append(epoch)
        return
    if kind not in OPERATION_KINDS:
        return
    operation_id = _text(payload.get("operation_id"))
    if operation_id is None:
        facts.malformed.append((seq, "an operation record names no operation"))
        return
    entry = facts.operations.setdefault(operation_id, _Operation())
    if kind == OPERATION_DECLARED:
        _declared(seq, payload, entry, facts)
    elif kind == OPERATION_VERIFIED:
        _verified(seq, payload, entry, facts)


def _declared(
    seq: int, payload: Mapping[str, object], entry: _Operation, facts: OperationFacts
) -> None:
    epoch = _epoch(payload.get("snapshot_epoch"))
    if epoch is None:
        facts.malformed.append((seq, "a declaration has no usable snapshot epoch"))
        return
    budget: int | None = None
    if "budget_remaining" in payload:
        budget = _epoch(payload.get("budget_remaining"))
        if budget is None:
            facts.malformed.append((seq, "a declaration has an unusable budget"))
            return
    entry.declared_seq, entry.snapshot_epoch, entry.budget = seq, epoch, budget


def _verified(
    seq: int, payload: Mapping[str, object], entry: _Operation, facts: OperationFacts
) -> None:
    effect, result = payload.get("effect"), payload.get("result")
    verifier = _text(payload.get("verifier")) or "a verifier"
    observation = _text(payload.get("observation")) or "no observation"
    if effect == "observed" and result == "verified":
        entry.verified.append((seq, verifier, observation))
    elif effect == "observed" and result in {"not_verified", "not_checked"}:
        entry.partial.append(seq)
    elif effect == "absent" and result in {"not_verified", "not_checked"}:
        entry.absent.append(seq)
    elif effect == "unknown":
        entry.unknown.append(seq)
    else:
        facts.malformed.append((seq, "a verification has an unknown effect or result"))


def decide(facts: OperationFacts, peer: PeerView) -> tuple[str, int | None, str] | None:
    """Return ``(verdict, evidence_seq, evidence)`` for a task with operation records.

    Parameters
    ----------
    facts : OperationFacts
        The task's operation evidence.
    peer : PeerView
        The follower's view of the hub, for the retry decision only.

    Returns
    -------
    tuple[str, int or None, str] or None
        The verdict, or ``None`` when the task has no operation record.
    """
    if not facts.present:
        return None
    effect = _effect(facts)
    return effect if effect is not None else _retry(facts, peer)


def effect_unknown(facts: OperationFacts) -> bool:
    """Return whether the task's external effect is unknown, leaving the retry decision aside.

    A task whose every declared operation was verified absent has a known effect
    (it did not happen), even when a later claim fenced its declaration, its budget
    is spent or the peer's freshness was not checked: those decide only whether a
    retry is allowed.

    Parameters
    ----------
    facts : OperationFacts
        The task's operation evidence.

    Returns
    -------
    bool
        ``True`` when the records leave the effect unknown and an inquiry is needed.
    """
    effect = _effect(facts) if facts.present else None
    return effect is not None and effect[0] == UNKNOWN_INQUIRE


def _effect(facts: OperationFacts) -> tuple[str, int | None, str] | None:
    """Return the verdict on the effect alone, or ``None`` when every operation is absent."""
    if facts.malformed:
        seq, text = facts.malformed[0]
        return UNKNOWN_INQUIRE, seq, text
    operations = facts.operations
    for operation_id, entry in operations.items():
        if entry.declared_seq is None:
            return UNKNOWN_INQUIRE, None, f"{operation_id} has records but no declaration"
        if entry.verified and entry.absent:
            return UNKNOWN_INQUIRE, entry.absent[0], f"verifications of {operation_id} disagree"
    verified = sorted(row for entry in operations.values() for row in entry.verified)
    if verified:
        seq, verifier, observation = verified[-1]
        return ALREADY_HAPPENED, seq, f"verified by {verifier}: {observation}"
    for entry in operations.values():
        if entry.partial:
            return UNKNOWN_INQUIRE, entry.partial[0], "effect present but not the requested result"
        if entry.unknown:
            return UNKNOWN_INQUIRE, entry.unknown[0], "the effect could not be observed"
        if not entry.checked:
            return UNKNOWN_INQUIRE, entry.declared_seq, "operation declared, effect not verified"
    return None


def _retry(facts: OperationFacts, peer: PeerView) -> tuple[str, int | None, str]:
    """Decide a task whose every declared operation was verified absent."""
    latest_claim = max(facts.claim_epochs, default=0)
    entries = list(facts.operations.values())
    for entry in entries:
        if entry.snapshot_epoch is not None and entry.snapshot_epoch < latest_claim:
            return UNKNOWN_INQUIRE, entry.declared_seq, "fence advanced past the declaration"
        if entry.budget == 0:
            return UNKNOWN_INQUIRE, entry.declared_seq, "budget remaining is 0"
    if peer.problem is not None:
        return UNKNOWN_INQUIRE, None, peer.problem
    evidence_seq = max(seq for entry in entries for seq in entry.absent)
    for cursor, tail in peer.cursors:
        if cursor < tail:
            return STALE_NODE, None, f"cursor {cursor} is behind tail {tail}"
        if cursor > tail:
            return UNKNOWN_INQUIRE, None, f"cursor {cursor} is ahead of tail {tail}"
    if not peer.cursors:
        return UNKNOWN_INQUIRE, evidence_seq, FRESHNESS_NOT_CHECKED
    return (
        SAFE_TO_RETRY,
        evidence_seq,
        "effect verified absent; declared at the current epoch; cursor equals tail",
    )
