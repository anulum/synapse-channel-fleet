<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Incident timeline

`synapse-fleet incident timeline` answers a recovery question from durable
records. It does not retry a task, prune a journal, or create a key.

[Try the local example](tutorials/incident-timeline.md) to see how an earlier
claim can block a retry even when a filter hides it.

```bash
synapse-fleet incident timeline /var/lib/synapse/events.db \
  --task T --since 1 --state-dir /var/lib/synapse-fleet/hubA --json
```

`JOURNAL` is an existing event-journal database. `--since` shows events at
that sequence and later. The verdict still uses every record of each task that
remains visible, so an earlier refusal is not dropped. `--state-dir` reads the
peer journal without a writer lease and changes nothing: a missing directory is
not created, a directory that is not owner-only mode 0700 is named as a peer
journal that cannot be read, and an interrupted prune is named as a problem and
left for the
sync daemon or `synapse-fleet journal verify` to recover. A retry is called
safe only when that live cursor equals its tail. Payload bodies are not
printed. When a Core `release` row carries a
sidecar `via` connection name, the timeline renders `owner=<owner> via=<via>`
beside `task=<task>` (and adds `"owner"` and `"via"` in `--json` output);
owner-socket `release` rows without `via` and all other event kinds keep their
existing format. A missing `partitioned` or `offline`
field is not treated as connected.

`--second-journal` reads a second existing event journal. It does not print
that file and it does not write either file. A verdict from the first journal
stands only when both journals show the same tail and both set `partitioned`
and `offline` to false. Subsequent lifecycle rows for the task that carry
neither `tail` nor connectivity flags (`partitioned` / `offline`) do not erase
an earlier confirmed connected tail, whereas a later explicit malformed `tail`
or a later partition/offline signal fails closed to `UNKNOWN_INQUIRE`. Any other
gap, including a missing tail or a missing connected flag, is
`UNKNOWN_INQUIRE`. The same path, a symlink, or a hard link is refused. A
separate copy of the bytes is a different file and does not prove a second
host. Leaving the flag off keeps the one-journal verdict.

A Core hub authenticates each journal row with its row key,
`<journal>.rowmac.key` beside the database. The command uses that file when it
exists. `--row-mac-key FILE` names the key of a journal copied without it, and
`--second-row-mac-key FILE` names the key of the second journal. A named key
that is missing, readable by others, malformed, or from another hub refuses
the command. No key is created. A journal whose rows carry MACs is refused
without its key.

## Operation records from a Core hub

A Core hub that serves `operation_record` and `operation_attempt` journals, per
claimed task, the operations declared on it (`operation_declared`), the answers
to requests to open attempts (`operation_attempt_answered`), their outcomes
(`operation_outcome`), their seals (`operation_sealed`), their stop read-backs
(`operation_stop_readback`) and their verifications (`operation_verified`), as
well as scope stops (`operation_stopped`) and resumes (`operation_resumed`).
Only a verification sent by an identity other than the
operation's declarer counts; a verification sent by the declarer is ignored, as
in Core's ledger (excluding a separate executor awaits attempt-bound observer
records in Core). When a task has operation rows, its verdict follows them:

- any independent verification with effect `observed` and result `verified` is
  `ALREADY_HAPPENED`, with the evidence `verified by <verifier>: <observation>`.
  A partial effect on another operation of the task, an unreconciled attempt, a
  standing stop, a later claim epoch or a zero budget does not undo it;
- independent `observed`+`verified` (or a recomputed `applied` stop read-back
  marker) and independent `absent` on the same operation disagree:
  `UNKNOWN_INQUIRE`;
- opposing `applied` and `sealed` markers or executor claims on the same
  attempt — a matched independent verification naming an attempt's `applied`
  marker blob, or its executor's `confirmed_done` claim (in `state` or
  `external_effect` on the sender's latest attempt), paired with a kept
  `operation_sealed` record or recomputed `sealed` stop read-back on that
  attempt; or symmetrically a matched `absent` verification naming its `sealed`
  blob, or its executor's `not_started` claim (in `state` or
  `external_effect`), paired with a recomputed `applied` stop read-back on that
  attempt, in either arrival order — contradict: `UNKNOWN_INQUIRE` at the first
  contradicting journal sequence, overriding `ALREADY_HAPPENED` and never
  allowing `SAFE_TO_RETRY` (matching marker pairs, unscoped verifications,
  cross-attempt verifications, non-executor outcomes, declarer
  self-verifications and mismatched markers do not contradict);
- an effect that is present but not the requested result, an effect that could
  not be observed, a declaration without an independent verification, a record
  without a declaration, or a malformed operation or stop row (including a
  missing sender on a declaration or verification, or a closing stop read-back
  whose `synapse.attempt-marker.v1` marker does not recompute against the
  declared intent digest) is `UNKNOWN_INQUIRE`;
- when every declared operation was independently verified `absent`, the task
  can be `SAFE_TO_RETRY` only if every opened attempt (`approved_fresh`) on the
  task is either `sealed` (`operation_sealed` or a listed
  `operation_stop_readback` whose marker recomputes to `sealed`) or reconciled
  by an independent observation. An independent `observed` or `absent`
  verification reconciles attempts in one of three cases, matching Core's
  ledger:
  - without a non-empty `marker_object` in `evidence` (unscoped), it reconciles
    every attempt that has already ended and never pre-reconciles an open one;
  - with a `marker_object` that recomputes from `(operation_id, attempt_id,
    intent_sha256)` to one attempt's `applied` blob — or to its `sealed` blob
    when `effect` is `absent` — it binds exclusively to that attempt (scoped to
    `evidence.attempt_id` when present), reconciling it immediately if ended or
    remembering the observation without ending or sealing it so it reconciles
    the instant any end record arrives, and never reconciling another attempt;
  - with a `marker_object` that fails recomputation, names another attempt's
    blob, or pairs a `sealed` blob with `observed` (mismatched), it reconciles
    nothing, with no fallback to the blanket rule.
  An attempt ended by a read-back whose marker recomputes to `applied` is never
  `SAFE_TO_RETRY`, whether or not an observation reconciled it. No scope
  containing a declared operation of the task (`operation:<id>`,
  `effect:<kind>`, `project:<namespace>`, or `installation`) has a standing
  stop, no later claim epoch passed the declaration's `snapshot_epoch`, the
  declared budget is not zero (an omitted budget is not zero), and the peer
  cursor equals its tail. A cursor behind its tail is `STALE_NODE`.

Outcome rows end an open attempt of the reporting executor on a terminal state
so an independent observation can reconcile it, and surface a contradiction
when the executor's `confirmed_done` or `not_started` claim opposes a `sealed`
or `applied` marker on its latest attempt; otherwise they decide nothing: an
exit is not an effect. A Core
hub's rows do not name their hub, so name it with `--peer-id` (the hub's peer
id in `--state-dir`) to have its freshness read. `--second-journal`
confirmation still needs tails in both journals, which a Core hub does not
write, so with it a hub journal stays `UNKNOWN_INQUIRE`.

## Verdicts

Each task gets one verdict, in this order:

1. `UNKNOWN_INQUIRE` when the evidence is missing, incomplete, or contradictory.
2. `ALREADY_HAPPENED` when a recovery assessment already observed the mutation.
3. `STALE_NODE` when a cursor is behind its durable tail.
4. `SAFE_TO_RETRY` only when recovery did not observe the mutation, authority
   may decide, `--state-dir` shows a peer cursor equal to its tail, and the
   budget remainder is not zero. Without that live cursor the verdict is
   `UNKNOWN_INQUIRE` and the evidence is `peer freshness not checked`.

An unknown outcome is never called safe. A cursor ahead of its tail is
`UNKNOWN_INQUIRE`, not a reason to retry.

The event may name `deployment_root`, `commit_repository` with
`commit_revision`, or `migration_database` with `migration_id`. Those fields
are read by the existing recovery assessments. `snapshot_epoch` and
`fence_epoch` are read by the existing authority decision. `budget_remaining`
of zero blocks a retry. Absent fields stay unknown. A Core hub's own claim,
release, and progress events carry none of these fields, so a hub journal on
its own gives `UNKNOWN_INQUIRE` with the evidence
`no recovery assessment for this task`.
