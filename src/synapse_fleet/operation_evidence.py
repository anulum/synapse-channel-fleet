# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — operation records read back from a hub journal
"""Answer the recovery question from a Core hub's operation records.

A Core hub journals, per claimed task, the operations declared on it
(``operation_declared``), the answers to requests to open attempts
(``operation_attempt_answered``), their outcomes (``operation_outcome``),
their seals (``operation_sealed``) and their verifications
(``operation_verified``). This module reads those rows and applies the task
rule of the recovery console design:

* only a verification from an identity other than the operation's declarer
  counts; a verification sent by the declarer is ignored, matching Core's
  ledger;
* any independent verification with effect ``observed`` and result ``verified``
  makes the task ``ALREADY_HAPPENED``; a partial effect on another operation,
  an unreconciled attempt, a later fence or a zero budget does not undo it;
* independent ``observed`` and ``verified`` together with independent
  ``absent`` on the same operation is a disagreement, ``UNKNOWN_INQUIRE``;
* an effect that is present but not the requested result, an effect that could
  not be observed, or a declaration without an independent verification is
  ``UNKNOWN_INQUIRE``;
* only when every declared operation was independently verified ``absent`` can
  the task be retried: every opened attempt must be either ``sealed`` or
  reconciled by an independent observation recorded after the attempt ended,
  the declaration's ``snapshot_epoch`` must not be below a later claim epoch on
  the task, the declared budget must not be zero (an omitted budget is not
  zero), and the peer cursor must equal its tail.

Outcome rows end an open attempt of the reporting executor on a terminal state
so a later independent observation can reconcile it, and otherwise decide
nothing: an exit is not an effect. Malformed operation rows make the task
``UNKNOWN_INQUIRE``.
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
OPERATION_ATTEMPT_ANSWERED = "operation_attempt_answered"
OPERATION_SEALED = "operation_sealed"
OPERATION_KINDS = frozenset(
    {
        OPERATION_DECLARED,
        OPERATION_OUTCOME,
        OPERATION_VERIFIED,
        OPERATION_ATTEMPT_ANSWERED,
        OPERATION_SEALED,
    }
)
CLAIM_KIND = "claim"
APPROVED_FRESH = "approved_fresh"
TERMINAL_OUTCOME_STATES = frozenset({"not_started", "confirmed_done", "confirmed_failed"})
OBSERVED_EFFECTS = frozenset({"observed", "absent"})
FRESHNESS_NOT_CHECKED = "peer freshness not checked"
"""Evidence of a task whose effect was verified absent, judged without the peer's freshness."""


@dataclass
class AttemptState:
    """What the journal shows for one opened attempt of an operation.

    Attributes
    ----------
    attempt_id : str
        Attempt identifier issued by ``operation_attempt_answered``.
    executor : str
        Identity that opened the attempt.
    seq : int
        Journal sequence at which the attempt was opened.
    ended : bool
        Whether a terminal outcome from its executor or a seal ended it.
    sealed : bool
        Whether a kept ``operation_sealed`` record ended the open attempt.
    reconciled : bool
        Whether an independent ``observed`` or ``absent`` verification was
        recorded after the attempt ended.
    """

    attempt_id: str
    executor: str
    seq: int
    ended: bool = False
    sealed: bool = False
    reconciled: bool = False


@dataclass
class _Operation:
    """Everything the journal says about one operation of the task."""

    declared_seq: int | None = None
    snapshot_epoch: int | None = None
    budget: int | None = None
    declarer: str | None = None
    attempts: list[AttemptState] = field(default_factory=list)
    verified: list[tuple[int, str, str, str]] = field(default_factory=list)
    partial: list[tuple[int, str]] = field(default_factory=list)
    absent: list[tuple[int, str]] = field(default_factory=list)
    unknown: list[tuple[int, str]] = field(default_factory=list)

    def independent_verified(self) -> list[tuple[int, str, str]]:
        """Return ``(seq, verifier, observation)`` rows not sent by the declarer."""
        return [
            (seq, verifier, observation)
            for seq, sender, verifier, observation in self.verified
            if sender != self.declarer
        ]

    def independent_partial(self) -> list[int]:
        """Return sequences of partial-effect rows not sent by the declarer."""
        return [seq for seq, sender in self.partial if sender != self.declarer]

    def independent_absent(self) -> list[int]:
        """Return sequences of absent-effect rows not sent by the declarer."""
        return [seq for seq, sender in self.absent if sender != self.declarer]

    def independent_unknown(self) -> list[int]:
        """Return sequences of unknown-effect rows not sent by the declarer."""
        return [seq for seq, sender in self.unknown if sender != self.declarer]

    @property
    def checked(self) -> bool:
        """Return whether any independent verification row exists for the operation."""
        return bool(
            self.independent_verified()
            or self.independent_partial()
            or self.independent_absent()
            or self.independent_unknown()
        )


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


def attempt_states(facts: OperationFacts, operation_id: str) -> tuple[AttemptState, ...]:
    """Return the recorded attempts of ``operation_id`` in ``facts``, in open order.

    Parameters
    ----------
    facts : OperationFacts
        The task's gathered operation evidence.
    operation_id : str
        Declared operation identifier.

    Returns
    -------
    tuple[AttemptState, ...]
        Recorded attempts, or empty when the operation is absent or has none.
    """
    entry = facts.operations.get(operation_id)
    return () if entry is None else tuple(entry.attempts)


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
    elif kind == OPERATION_OUTCOME:
        _outcome(payload, entry)
    elif kind == OPERATION_VERIFIED:
        _verified(seq, payload, entry, facts)
    elif kind == OPERATION_ATTEMPT_ANSWERED:
        _attempt_answered(seq, payload, entry, facts)
    else:
        _sealed(seq, payload, entry, facts)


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
    sender = _text(payload.get("sender"))
    if sender is None:
        facts.malformed.append((seq, "a declaration has no usable sender"))
        return
    if entry.declared_seq is None:
        entry.declared_seq = seq
        entry.snapshot_epoch = epoch
        entry.budget = budget
        entry.declarer = sender


def _outcome(payload: Mapping[str, object], entry: _Operation) -> None:
    sender = _text(payload.get("sender"))
    state = _text(payload.get("state"))
    if sender is None or state not in TERMINAL_OUTCOME_STATES:
        return
    for attempt in entry.attempts:
        if not attempt.ended and attempt.executor == sender:
            attempt.ended = True


def _attempt_answered(
    seq: int, payload: Mapping[str, object], entry: _Operation, facts: OperationFacts
) -> None:
    answer = _text(payload.get("answer"))
    if answer is None:
        facts.malformed.append((seq, "an attempt answer has no usable answer"))
        return
    if answer != APPROVED_FRESH:
        return
    sender = _text(payload.get("sender"))
    attempt_id = _text(payload.get("attempt_id"))
    if sender is None or attempt_id is None:
        facts.malformed.append((seq, "an opened attempt lacks sender or attempt_id"))
        return
    entry.attempts.append(AttemptState(attempt_id=attempt_id, executor=sender, seq=seq))


def _sealed(
    seq: int, payload: Mapping[str, object], entry: _Operation, facts: OperationFacts
) -> None:
    attempt_id = _text(payload.get("attempt_id"))
    if attempt_id is None:
        facts.malformed.append((seq, "a seal record names no attempt"))
        return
    for attempt in entry.attempts:
        if attempt.attempt_id == attempt_id and not attempt.ended:
            attempt.ended = attempt.sealed = True


def _verified(
    seq: int, payload: Mapping[str, object], entry: _Operation, facts: OperationFacts
) -> None:
    effect, result = payload.get("effect"), payload.get("result")
    non_verified = {"not_verified", "not_checked"}
    valid = (
        (effect == "observed" and result == "verified")
        or (effect == "observed" and result in non_verified)
        or (effect == "absent" and result in non_verified)
        or (effect == "unknown" and result in non_verified)
    )
    if not valid:
        facts.malformed.append((seq, "a verification has an unknown effect or result"))
        return
    sender = _text(payload.get("sender"))
    if sender is None:
        facts.malformed.append((seq, "a verification has no usable sender"))
        return
    verifier = _text(payload.get("verifier")) or "a verifier"
    observation = _text(payload.get("observation")) or "no observation"
    if effect == "observed" and result == "verified":
        entry.verified.append((seq, sender, verifier, observation))
    elif effect == "observed":
        entry.partial.append((seq, sender))
    elif effect == "absent":
        entry.absent.append((seq, sender))
    else:
        entry.unknown.append((seq, sender))
    if entry.declarer is not None and sender != entry.declarer and effect in OBSERVED_EFFECTS:
        for attempt in entry.attempts:
            if attempt.ended:
                attempt.reconciled = True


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

    A task whose every declared operation was independently verified absent has
    a known effect (it did not happen), even when an attempt has not yet been
    reconciled, a later claim fenced its declaration, its budget is spent or
    the peer's freshness was not checked: those decide only whether a retry is
    allowed.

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
        if entry.independent_verified() and entry.independent_absent():
            return (
                UNKNOWN_INQUIRE,
                entry.independent_absent()[0],
                f"verifications of {operation_id} disagree",
            )
    verified = sorted(row for entry in operations.values() for row in entry.independent_verified())
    if verified:
        seq, verifier, observation = verified[-1]
        return ALREADY_HAPPENED, seq, f"verified by {verifier}: {observation}"
    for entry in operations.values():
        partial = entry.independent_partial()
        if partial:
            return UNKNOWN_INQUIRE, partial[0], "effect present but not the requested result"
        unknown = entry.independent_unknown()
        if unknown:
            return UNKNOWN_INQUIRE, unknown[0], "the effect could not be observed"
        if not entry.checked:
            return UNKNOWN_INQUIRE, entry.declared_seq, "operation declared, effect not verified"
    return None


def _retry(facts: OperationFacts, peer: PeerView) -> tuple[str, int | None, str]:
    """Decide a task whose every declared operation was independently verified absent."""
    for operation_id, entry in facts.operations.items():
        for attempt in entry.attempts:
            if not (attempt.sealed or attempt.reconciled):
                return (
                    UNKNOWN_INQUIRE,
                    attempt.seq,
                    (
                        f"attempt {attempt.attempt_id} of {operation_id} "
                        "is neither sealed nor reconciled"
                    ),
                )
    latest_claim = max(facts.claim_epochs, default=0)
    entries = list(facts.operations.values())
    for entry in entries:
        if entry.snapshot_epoch is not None and entry.snapshot_epoch < latest_claim:
            return UNKNOWN_INQUIRE, entry.declared_seq, "fence advanced past the declaration"
        if entry.budget == 0:
            return UNKNOWN_INQUIRE, entry.declared_seq, "budget remaining is 0"
    if peer.problem is not None:
        return UNKNOWN_INQUIRE, None, peer.problem
    evidence_seq = max(seq for entry in entries for seq in entry.independent_absent())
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
