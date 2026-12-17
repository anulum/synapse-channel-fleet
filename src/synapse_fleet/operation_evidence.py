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
their seals (``operation_sealed``), their stop read-backs
(``operation_stop_readback``) and their verifications (``operation_verified``),
together with scope stops (``operation_stopped``) and resumes
(``operation_resumed``). This module reads those rows and applies the task rule
of the recovery console design:

* only a verification from an identity other than the operation's declarer
  counts; a verification sent by the declarer is ignored, matching Core's
  ledger;
* any independent verification with effect ``observed`` and result ``verified``
  makes the task ``ALREADY_HAPPENED``; a partial effect on another operation,
  an unreconciled attempt, a standing stop, a later fence or a zero budget does
  not undo it;
* independent ``observed`` and ``verified`` (or a recomputed ``applied`` stop
  read-back marker) together with independent ``absent`` on the same operation
  is a disagreement, ``UNKNOWN_INQUIRE``;
* opposing ``applied`` and ``sealed`` markers or executor claims on the same
  attempt — a matched independent verification naming an attempt's ``applied``
  marker blob, or its executor's ``confirmed_done`` claim (in ``state`` or
  ``external_effect`` on the sender's latest attempt), paired with a kept
  ``operation_sealed`` record or recomputed ``sealed`` stop read-back on that
  attempt; or symmetrically a matched ``absent`` verification naming its
  ``sealed`` blob, or its executor's ``not_started`` claim (in ``state`` or
  ``external_effect``), paired with a recomputed ``applied`` stop read-back on
  that attempt, in either arrival order — are a contradiction,
  ``UNKNOWN_INQUIRE`` at the first contradicting journal sequence, overriding
  ``ALREADY_HAPPENED`` and never permitting ``SAFE_TO_RETRY``;
* an effect that is present but not the requested result, an effect that could
  not be observed, or a declaration without an independent verification is
  ``UNKNOWN_INQUIRE``;
* only when every declared operation was independently verified ``absent`` can
  the task be retried: every opened attempt must be either ``sealed`` (by
  ``operation_sealed`` or by a listed ``operation_stop_readback`` whose marker
  recomputes to ``sealed``) or reconciled by an independent observation. An
  independent ``observed`` or ``absent`` verification reconciles in one of
  three cases, matching Core's ledger:

  - **unscoped** (no non-empty ``marker_object`` in ``evidence``): reconciles
    every attempt that has already ended, and never pre-reconciles an open one;
  - **matched** (``marker_object`` recomputes from ``(operation_id, attempt_id,
    intent_sha256)`` to one attempt's ``applied`` blob, or to its ``sealed``
    blob with ``effect == "absent"``): binds exclusively to that attempt,
    marking it reconciled immediately if ended or remembering the observation
    without ending or sealing it so it reconciles the instant any end record
    arrives, and never reconciling another attempt;
  - **mismatched** (``marker_object`` is present yet fails recomputation, names
    another attempt's blob, or pairs a ``sealed`` blob with ``observed``):
    reconciles nothing, with no fallback to the blanket rule.

  No scope containing a declared operation of the task may have a standing
  stop, the declaration's ``snapshot_epoch`` must not be below a later claim
  epoch on the task, the declared budget must not be zero (an omitted budget is
  not zero), and the peer cursor must equal its tail. An attempt ended by a
  recomputed ``applied`` stop read-back is never ``SAFE_TO_RETRY``.

Outcome rows end an open attempt of the reporting executor on a terminal state
so an independent observation can reconcile it, and surface a contradiction
when the executor's claim (``confirmed_done`` against a ``sealed`` marker, or
``not_started`` against an ``applied`` marker) opposes a marker on its latest
attempt; otherwise they decide nothing: an exit is not an effect. Malformed
operation or stop rows make the task ``UNKNOWN_INQUIRE``.
"""

from __future__ import annotations

import hashlib
import re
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
OPERATION_STOP_READBACK = "operation_stop_readback"
OPERATION_KINDS = frozenset(
    {
        OPERATION_DECLARED,
        OPERATION_OUTCOME,
        OPERATION_VERIFIED,
        OPERATION_ATTEMPT_ANSWERED,
        OPERATION_SEALED,
        OPERATION_STOP_READBACK,
    }
)
OPERATION_STOPPED = "operation_stopped"
OPERATION_RESUMED = "operation_resumed"
SCOPE_STOP_KINDS = frozenset({OPERATION_STOPPED, OPERATION_RESUMED})
CLAIM_KIND = "claim"
APPROVED_FRESH = "approved_fresh"
TERMINAL_OUTCOME_STATES = frozenset({"not_started", "confirmed_done", "confirmed_failed"})
OBSERVED_EFFECTS = frozenset({"observed", "absent"})
READBACK_SEALED = "sealed"
READBACK_APPLIED = "applied"
READBACK_UNSEALABLE = "unsealable"
READBACK_UNREAD = "unread"
CLOSING_READBACKS = frozenset({READBACK_SEALED, READBACK_APPLIED})
READBACK_RESULTS = frozenset(
    {READBACK_SEALED, READBACK_APPLIED, READBACK_UNSEALABLE, READBACK_UNREAD}
)
MARKER_FORMAT = "synapse.attempt-marker.v1"
MARKER_NAMESPACE = "refs/synapse/attempts/"
MARKER_OBJECT_LENGTHS = {"sha1": 40, "sha256": 64}
_MARKER_FORMATS_BY_LENGTH = {length: fmt for fmt, length in MARKER_OBJECT_LENGTHS.items()}
_MARKER_UNSCOPED = "unscoped"
_MARKER_MATCHED = "matched"
_MARKER_MISMATCHED = "mismatched"
SCOPE_INSTALLATION = "installation"
FRESHNESS_NOT_CHECKED = "peer freshness not checked"
"""Evidence of a task whose effect was verified absent, judged without the peer's freshness."""

_OPERATION_ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_ATTEMPT_ID_RE = re.compile(r"[0-9a-f]{32}")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")
_HEX_RE = re.compile(r"[0-9a-f]+")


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
    ended : bool, default=False
        Whether a terminal outcome from its executor, a seal, or a recomputed
        ``applied`` stop read-back ended it.
    sealed : bool, default=False
        Whether ``operation_sealed`` or a verified ``sealed`` stop read-back
        sealed the attempt.
    applied : bool, default=False
        Whether a listed stop read-back whose marker recomputes to ``applied``
        ended the attempt. Never set together with ``sealed``.
    reconciled : bool, default=False
        Whether the attempt has ended and been reconciled by an unscoped
        independent observation after its end or by an independent observation
        whose marker recomputes to this attempt in either order.
    """

    attempt_id: str
    executor: str
    seq: int
    ended: bool = False
    sealed: bool = False
    applied: bool = False
    reconciled: bool = False


@dataclass
class _Operation:
    """Everything the journal says about one operation of the task."""

    declared_seq: int | None = None
    snapshot_epoch: int | None = None
    budget: int | None = None
    declarer: str | None = None
    effect: str | None = None
    intent_sha256: str | None = None
    scopes: tuple[str, ...] = ()
    attempts: list[AttemptState] = field(default_factory=list)
    marker_observed: set[int] = field(default_factory=set)
    verified_applied: set[int] = field(default_factory=set)
    verified_sealed: set[int] = field(default_factory=set)
    claimed_done: set[int] = field(default_factory=set)
    claimed_none: set[int] = field(default_factory=set)
    contradicted_seq: int | None = None
    applied_readbacks: list[int] = field(default_factory=list)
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
    scope_malformed: list[tuple[int, str]] = field(default_factory=list)
    standing_stops: dict[str, int] = field(default_factory=dict)
    stop_listed: dict[int, frozenset[tuple[str, str]]] = field(default_factory=dict)
    stop_readbacks: dict[tuple[int, str], str] = field(default_factory=dict)

    @property
    def present(self) -> bool:
        """Return whether the task has any operation record."""
        return bool(self.operations or self.malformed)


@dataclass(frozen=True)
class PeerView:
    """What the follower's peer journal says, as the timeline already reads it.

    Attributes
    ----------
    cursors : tuple[tuple[int, int], ...], default=()
        ``(cursor, tail)`` pairs read from the peer journal.
    problem : str | None, default=None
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


def _scopes_of(operation_id: str, declarer: str, effect: str | None) -> tuple[str, ...]:
    """Return every scope containing a declared operation, narrowest first."""
    scopes = [f"operation:{operation_id}"]
    if effect:
        scopes.append(f"effect:{effect}")
    scopes.append(f"project:{declarer.split('/', 1)[0]}")
    scopes.append(SCOPE_INSTALLATION)
    return tuple(scopes)


def _git_blob_id(
    kind: str, operation_id: str, attempt_id: str, intent_sha256: str, object_format: str
) -> str:
    """Compute the ``synapse.attempt-marker.v1`` Git blob object id."""
    data = (
        f"{MARKER_FORMAT}\n"
        f"kind {kind}\n"
        f"operation {operation_id}\n"
        f"attempt {attempt_id}\n"
        f"intent {intent_sha256}\n"
    ).encode("ascii")
    digest = hashlib.new(object_format, usedforsecurity=False)
    digest.update(b"blob %d\0" % len(data) + data)
    return digest.hexdigest()


def _recompute_marker_kind(
    *,
    operation_id: str,
    attempt_id: str,
    intent_sha256: str | None,
    marker_ref: str,
    object_format: str,
    marker_object: str,
) -> str | None:
    """Recompute ``sealed`` or ``applied`` from a read-back's marker fields, or ``None``."""
    expected_length = MARKER_OBJECT_LENGTHS.get(object_format)
    if (
        intent_sha256 is None
        or expected_length is None
        or _OPERATION_ID_RE.fullmatch(operation_id) is None
        or _ATTEMPT_ID_RE.fullmatch(attempt_id) is None
        or _DIGEST_RE.fullmatch(intent_sha256) is None
        or marker_ref != MARKER_NAMESPACE + attempt_id
        or len(marker_object) != expected_length
        or _HEX_RE.fullmatch(marker_object) is None
    ):
        return None
    if marker_object == _git_blob_id(
        READBACK_SEALED, operation_id, attempt_id, intent_sha256, object_format
    ):
        return READBACK_SEALED
    if marker_object == _git_blob_id(
        READBACK_APPLIED, operation_id, attempt_id, intent_sha256, object_format
    ):
        return READBACK_APPLIED
    return None


def _mark_ended(entry: _Operation, attempt: AttemptState) -> None:
    """Mark ``attempt`` ended and reconcile it if its marker was already observed."""
    attempt.ended = True
    if id(attempt) in entry.marker_observed:
        attempt.reconciled = True


def _record_contradiction(entry: _Operation, seq: int) -> None:
    """Record the first contradiction on ``entry``; refuse a non-positive sequence."""
    if seq < 1:
        raise ValueError("a contradiction requires a positive journal sequence")
    if entry.contradicted_seq is None:
        entry.contradicted_seq = seq


def _note_outcome_claims(
    entry: _Operation, last: AttemptState, state: str, external_effect: str, seq: int
) -> None:
    """Record executor claims on ``last`` and contradict against opposing markers."""
    attempt_key = id(last)
    if "confirmed_done" in (state, external_effect):
        entry.claimed_done.add(attempt_key)
        if last.sealed:
            _record_contradiction(entry, seq)
    if "not_started" in (state, external_effect):
        entry.claimed_none.add(attempt_key)
        if last.applied:
            _record_contradiction(entry, seq)


def _marker_object_format(marker_object: str) -> str | None:
    """Return ``sha1`` or ``sha256`` for a valid marker object id, else ``None``."""
    if _HEX_RE.fullmatch(marker_object) is None:
        return None
    return _MARKER_FORMATS_BY_LENGTH.get(len(marker_object))


def _attempt_matched_marker(
    operation_id: str,
    attempt_id: str,
    intent_sha256: str,
    *,
    object_format: str,
    marker_object: str,
    effect: str,
) -> str | None:
    """Return ``applied`` or ``sealed`` when ``marker_object`` matches ``attempt_id``.

    An ``applied`` blob matches either ``observed`` or ``absent`` (branch moved);
    a ``sealed`` blob matches only ``absent``, never ``observed``.
    """
    if (
        _OPERATION_ID_RE.fullmatch(operation_id) is None
        or _ATTEMPT_ID_RE.fullmatch(attempt_id) is None
        or _DIGEST_RE.fullmatch(intent_sha256) is None
    ):
        return None
    if marker_object == _git_blob_id(
        READBACK_APPLIED, operation_id, attempt_id, intent_sha256, object_format
    ):
        return READBACK_APPLIED
    if effect == "absent" and marker_object == _git_blob_id(
        READBACK_SEALED, operation_id, attempt_id, intent_sha256, object_format
    ):
        return READBACK_SEALED
    return None


def _match_marker_attempt(
    entry: _Operation,
    operation_id: str,
    effect: str,
    evidence: Mapping[str, object] | None,
) -> tuple[str, AttemptState | None, str | None]:
    """Classify ``evidence`` as ``unscoped``, ``matched`` (one attempt + blob) or ``mismatched``.

    When ``evidence`` carries ``attempt_id``, only that attempt is checked so a
    blob belonging to another attempt is ``mismatched``. When ``attempt_id`` is
    absent (rows written before ``0.99.59`` carried 32-hex attempt ids in
    evidence), every attempt of ``entry`` is checked; at most one can match
    because the marker blob hashes the attempt id.
    """
    if evidence is None:
        return _MARKER_UNSCOPED, None, None
    raw_marker = evidence.get("marker_object")
    if not isinstance(raw_marker, str) or not raw_marker:
        return _MARKER_UNSCOPED, None, None
    intent_sha256 = entry.intent_sha256
    object_format = _marker_object_format(raw_marker)
    if intent_sha256 is None or object_format is None:
        return _MARKER_MISMATCHED, None, None
    raw_attempt = evidence.get("attempt_id")
    if raw_attempt is not None:
        candidates = [attempt for attempt in entry.attempts if attempt.attempt_id == raw_attempt]
    else:
        candidates = list(entry.attempts)
    for attempt in candidates:
        blob_kind = _attempt_matched_marker(
            operation_id,
            attempt.attempt_id,
            intent_sha256,
            object_format=object_format,
            marker_object=raw_marker,
            effect=effect,
        )
        if blob_kind is not None:
            return _MARKER_MATCHED, attempt, blob_kind
    return _MARKER_MISMATCHED, None, None


def collect(kind: str, seq: int, payload: Mapping[str, object], facts: OperationFacts) -> None:
    """Add one journal row of the task or of an operation scope to ``facts``.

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
    if kind in SCOPE_STOP_KINDS:
        _scope_stop(kind, seq, payload, facts)
        return
    if kind not in OPERATION_KINDS:
        return
    operation_id = _text(payload.get("operation_id"))
    if operation_id is None:
        facts.malformed.append((seq, "an operation record names no operation"))
        return
    entry = facts.operations.setdefault(operation_id, _Operation())
    if kind == OPERATION_DECLARED:
        _declared(seq, payload, entry, facts, operation_id)
    elif kind == OPERATION_OUTCOME:
        _outcome(seq, payload, entry)
    elif kind == OPERATION_VERIFIED:
        _verified(seq, operation_id, payload, entry, facts)
    elif kind == OPERATION_ATTEMPT_ANSWERED:
        _attempt_answered(seq, payload, entry, facts)
    elif kind == OPERATION_SEALED:
        _sealed(seq, payload, entry, facts)
    else:
        _stop_readback(seq, operation_id, payload, entry, facts)


def _scope_stop(kind: str, seq: int, payload: Mapping[str, object], facts: OperationFacts) -> None:
    scope = _text(payload.get("scope"))
    if scope is None:
        facts.scope_malformed.append((seq, "a scope stop record names no scope"))
        return
    if kind == OPERATION_RESUMED:
        facts.standing_stops.pop(scope, None)
        return
    listed_raw = payload.get("listed")
    if listed_raw is not None and not isinstance(listed_raw, list):
        facts.scope_malformed.append((seq, "a stop record has an unusable listed field"))
        return
    pairs: set[tuple[str, str]] = set()
    for item in listed_raw or ():
        if not isinstance(item, Mapping):
            facts.scope_malformed.append((seq, "a stop record carries a malformed listed entry"))
            return
        op_id = _text(item.get("operation_id"))
        att_id = _text(item.get("attempt_id"))
        if op_id is None or att_id is None:
            facts.scope_malformed.append((seq, "a stop record carries an incomplete listed entry"))
            return
        pairs.add((op_id, att_id))
    facts.standing_stops[scope] = seq
    facts.stop_listed[seq] = frozenset(pairs)


def _declared(
    seq: int,
    payload: Mapping[str, object],
    entry: _Operation,
    facts: OperationFacts,
    operation_id: str,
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
        entry.effect = _text(payload.get("effect"))
        entry.intent_sha256 = _text(payload.get("intent_sha256"))
        entry.scopes = _scopes_of(operation_id, sender, entry.effect)


def _outcome(seq: int, payload: Mapping[str, object], entry: _Operation) -> None:
    sender = _text(payload.get("sender"))
    if sender is None:
        return
    state = _text(payload.get("state")) or ""
    external_effect = _text(payload.get("external_effect")) or ""
    last = next(
        (attempt for attempt in reversed(entry.attempts) if attempt.executor == sender),
        None,
    )
    if last is not None:
        _note_outcome_claims(entry, last, state, external_effect, seq)
    if state not in TERMINAL_OUTCOME_STATES:
        return
    for attempt in entry.attempts:
        if not attempt.ended and attempt.executor == sender:
            _mark_ended(entry, attempt)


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
            attempt.sealed = True
            _mark_ended(entry, attempt)
            attempt_key = id(attempt)
            if attempt_key in entry.claimed_done or attempt_key in entry.verified_applied:
                _record_contradiction(entry, seq)


def _stop_readback(
    seq: int,
    operation_id: str,
    payload: Mapping[str, object],
    entry: _Operation,
    facts: OperationFacts,
) -> None:
    stop_seq = payload.get("stop_seq")
    attempt_id = _text(payload.get("attempt_id"))
    result = _text(payload.get("result"))
    if (
        isinstance(stop_seq, bool)
        or not isinstance(stop_seq, int)
        or stop_seq <= 0
        or attempt_id is None
        or result not in READBACK_RESULTS
    ):
        facts.malformed.append((seq, "a stop read-back has an unusable stop, attempt or result"))
        return
    listed = facts.stop_listed.get(stop_seq)
    if listed is None or (operation_id, attempt_id) not in listed:
        facts.malformed.append((seq, "a stop read-back names an attempt the stop did not list"))
        return
    if result in CLOSING_READBACKS:
        marker_ref = _text(payload.get("marker_ref"))
        object_format = _text(payload.get("object_format"))
        marker_object = _text(payload.get("marker_object"))
        if marker_ref is None or object_format is None or marker_object is None:
            facts.malformed.append((seq, "a closing stop read-back lacks marker fields"))
            return
        recomputed = _recompute_marker_kind(
            operation_id=operation_id,
            attempt_id=attempt_id,
            intent_sha256=entry.intent_sha256,
            marker_ref=marker_ref,
            object_format=object_format,
            marker_object=marker_object,
        )
        if recomputed != result:
            facts.malformed.append((seq, "a stop read-back marker does not match the declaration"))
            return
    key = (stop_seq, attempt_id)
    current = facts.stop_readbacks.get(key)
    if current is None or (current == READBACK_UNREAD and result in CLOSING_READBACKS):
        facts.stop_readbacks[key] = result
    if result == READBACK_SEALED:
        for attempt in entry.attempts:
            if attempt.attempt_id == attempt_id and not attempt.applied:
                attempt.sealed = True
                _mark_ended(entry, attempt)
                attempt_key = id(attempt)
                if attempt_key in entry.claimed_done or attempt_key in entry.verified_applied:
                    _record_contradiction(entry, seq)
    elif result == READBACK_APPLIED and facts.stop_readbacks.get(key) == READBACK_APPLIED:
        entry.applied_readbacks.append(seq)
        for attempt in entry.attempts:
            if attempt.attempt_id == attempt_id and not attempt.sealed:
                attempt.applied = True
                _mark_ended(entry, attempt)
                attempt_key = id(attempt)
                if attempt_key in entry.claimed_none or attempt_key in entry.verified_sealed:
                    _record_contradiction(entry, seq)


def _verified(
    seq: int,
    operation_id: str,
    payload: Mapping[str, object],
    entry: _Operation,
    facts: OperationFacts,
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
        raw_evidence = payload.get("evidence")
        evidence = raw_evidence if isinstance(raw_evidence, Mapping) else None
        match_kind, matched, blob_kind = _match_marker_attempt(
            entry, operation_id, str(effect), evidence
        )
        if matched is not None:
            attempt_key = id(matched)
            entry.marker_observed.add(attempt_key)
            if blob_kind == READBACK_APPLIED:
                entry.verified_applied.add(attempt_key)
                if matched.sealed:
                    _record_contradiction(entry, seq)
            else:
                entry.verified_sealed.add(attempt_key)
                if matched.applied:
                    _record_contradiction(entry, seq)
            if matched.ended:
                matched.reconciled = True
        elif match_kind == _MARKER_UNSCOPED:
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
    tuple[str, int | None, str] | None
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
    reconciled, a scope containing the operation is stopped, a later claim
    fenced its declaration, its budget is spent or the peer's freshness was not
    checked: those decide only whether a retry is allowed.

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
    if facts.scope_malformed:
        seq, text = facts.scope_malformed[0]
        return UNKNOWN_INQUIRE, seq, text
    operations = facts.operations
    for operation_id, entry in operations.items():
        if entry.declared_seq is None:
            return UNKNOWN_INQUIRE, None, f"{operation_id} has records but no declaration"
        if entry.contradicted_seq is not None:
            return (
                UNKNOWN_INQUIRE,
                entry.contradicted_seq,
                f"opposing markers or claims for {operation_id} contradict",
            )
        if entry.independent_absent() and (entry.independent_verified() or entry.applied_readbacks):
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
        if entry.contradicted_seq is not None:
            return (
                UNKNOWN_INQUIRE,
                entry.contradicted_seq,
                f"opposing markers or claims for {operation_id} contradict",
            )
        for attempt in entry.attempts:
            if attempt.applied:
                return (
                    UNKNOWN_INQUIRE,
                    attempt.seq,
                    f"attempt {attempt.attempt_id} of {operation_id} is applied",
                )
            if not (attempt.sealed or attempt.reconciled):
                return (
                    UNKNOWN_INQUIRE,
                    attempt.seq,
                    (
                        f"attempt {attempt.attempt_id} of {operation_id} "
                        "is neither sealed nor reconciled"
                    ),
                )
    for entry in facts.operations.values():
        for scope in entry.scopes:
            stop_seq = facts.standing_stops.get(scope)
            if stop_seq is not None:
                return UNKNOWN_INQUIRE, stop_seq, f"scope {scope} is stopped"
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
