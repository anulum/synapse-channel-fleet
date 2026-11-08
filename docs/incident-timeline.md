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

```bash
synapse-fleet incident timeline /var/lib/synapse/events.db \
  --task T --since 1 --state-dir /var/lib/synapse-fleet/hubA --json
```

`JOURNAL` is an existing event-journal database. `--since` shows events at
that sequence and later. The verdict still uses every record of each task that
remains visible, so an earlier refusal is not dropped. `--state-dir` reads the
peer journal. A retry is called safe only when that live cursor equals its
tail. Payload bodies are not printed. A missing `partitioned` or `offline`
field is not treated as connected.

`--second-journal` reads a second existing event journal. It does not print
that file and it does not write either file. A verdict from the first journal
stands only when both journals show the same tail and both set `partitioned`
and `offline` to false. Any other gap, including a missing tail or a missing
connected flag, is `UNKNOWN_INQUIRE`. The same path, a symlink, or a hard
link is refused. A separate copy of the bytes is a different file and does
not prove a second host. Leaving the flag off keeps the one-journal verdict.

A Core hub authenticates each journal row with its row key,
`<journal>.rowmac.key` beside the database. The command uses that file when it
exists. `--row-mac-key FILE` names the key of a journal copied without it, and
`--second-row-mac-key FILE` names the key of the second journal. A named key
that is missing, readable by others, malformed, or from another hub refuses
the command. No key is created. A journal whose rows carry MACs is refused
without its key.

## Operation records from a Core hub

A Core hub that serves `operation_record` journals, per claimed task, the
operations declared on it (`operation_declared`), their outcomes
(`operation_outcome`) and their verifications (`operation_verified`). When a
task has such rows, its verdict follows them:

- any verification with effect `observed` and result `verified` is
  `ALREADY_HAPPENED`, with the evidence `verified by <verifier>: <observation>`.
  A partial effect on another operation of the task, a later claim epoch or a
  zero budget does not undo it;
- `observed`+`verified` and `absent` on the same operation disagree:
  `UNKNOWN_INQUIRE`;
- an effect that is present but not the requested result, an effect that could
  not be observed, a declaration without a verification, a record without a
  declaration, or a malformed operation row is `UNKNOWN_INQUIRE`;
- when every declared operation was verified `absent`, the task can be
  `SAFE_TO_RETRY` only if no later claim epoch passed the declaration's
  `snapshot_epoch`, the declared budget is not zero (an omitted budget is not
  zero), and the peer cursor equals its tail. A cursor behind its tail is
  `STALE_NODE`.

Outcome rows are listed but decide nothing: an exit is not an effect. A Core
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
