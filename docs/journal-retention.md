<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Bounded journal segments and explicit retention

Fleet bounds each mutable peer journal by rotating it into immutable,
owner-read-only JSONL segments. Rotation limits bound the active file; they do
not delete evidence. A versioned checkpoint makes restart work proportional to
the verified suffix, and an operator may explicitly remove only the segment
prefix proven by that checkpoint.

## Durable layout

Each peer uses these surfaces below the daemon state directory:

```text
journal/<peer>.jsonl                         mutable active suffix
journal/segments/<peer>/manifest.json       checksummed ordered chain and bound instance
journal/segments/<peer>/<range>.jsonl       owner-only read-only segment
cursor/<peer>.cursor                        exact durable tail
checkpoint/observed.json                    checksummed causal global fold basis
checkpoint/observed-v2.json                 a 0.12.0 checkpoint, read only until replaced
```

The manifest records every segment's sequence range, byte count, content
SHA-256, and prior chain SHA-256. Missing, extra, reordered, writable, or
checksum-mismatched segments fail closed. The compact manifest base retains
the last pruned sequence and chain digest, so a checkpoint can continue to
prove the retained suffix after raw prefix files are removed.

The optional configuration object sets positive integer rotation limits:

```json
"journal": {
  "segment_max_bytes": 16777216,
  "segment_max_events": 50000
}
```

These are the defaults when `journal` is omitted. `segment_max_bytes` cannot
exceed 64 MiB. Reaching either limit seals the active file. A single encoded
append cannot exceed 8 MiB; therefore an interruption after durable append and
before sealing can leave at most a 72 MiB active recovery suffix. Larger or
non-regular active files fail closed before allocation, and a suffix at the
ceiling must be sealed before another append. No Fleet configuration schedules
deletion, and the daemon never invokes prune automatically.

Secure journal mutation and state-directory traversal currently require POSIX
descriptor primitives (`O_NOFOLLOW`, `O_DIRECTORY`, `openat`, and `fsync`). On
platforms without those primitives Fleet fails closed before changing journal
state. Portable operator inputs retain their separately documented Windows
handle and ownership checks.

### Upgrade custody for earlier unbounded state

Before upgrading a state directory created with an earlier build that admitted
larger rotation thresholds, stop its daemon and use that earlier build to
complete or roll back any interrupted prune. Create a fresh checkpoint and
prune its covered prefix, then verify that every remaining active or sealed
segment is at most 72 MiB. Preserve a filesystem-level copy until the upgraded
`journal verify` succeeds. The upgraded reader deliberately refuses a larger
legacy file rather than allocating from untrusted length or silently rewriting
evidence.

## Checkpoint and restart contract

Stop the daemon before maintenance so the command can acquire its writer lock:

The maintenance lock retains one validated state-root descriptor through
checkpoint verification and prune recovery. If the configured root or an
ancestor is replaced, maintenance refuses further work; a replacement tree is
never treated as the continuation of the held transaction.

```bash
systemctl stop synapse-fleet-sync@hubA
synapse-fleet journal checkpoint \
  --state-dir /var/lib/synapse-fleet/hubA --json
```

Checkpoint creation first verifies every cursor and segment chain, then force
seals each non-empty active suffix. It stores per-peer cursors and chain
proofs, cumulative event counts, and the order-preserving event basis needed
to reproduce Core's observed-state fold. Since version two it retains the latest task
snapshot per hub/task, every available content-bound parent in those heads'
causal closure, the canonical intermediate same-hub bridge suppressing any
remote head, and a minimal canonical cycle witness whenever a task's causal
graph contains a cycle. This preserves exact Core task winners, `causal-head`
provenance, conflict sets, and `cycle-rejected` status across checkpointing and
pruning while keeping ordinary same-hub update streams bounded. The
checkpoint becomes the causal-history horizon: a later event that names an
older pruned snapshot remains visibly unresolved because that parent can no
longer be verified. The default 8 MiB bound (`MAX_CHECKPOINT_BYTES`) refuses unreviewed
growth before any prune; callers with a reviewed larger logical state may pass
an explicit positive `max_bytes` bound to `JournalCheckpoint.to_bytes`,
`write_checkpoint`, `load_checkpoint`, `write_checkpoint_at`, and
`load_checkpoint_at`. Fleet atomically replaces the owner-only checkpoint and
verifies the persisted result.

On restart, Fleet verifies the checkpoint and its segment ancestry, seeds the
Core follower from the checkpoint anchors/cursors, and decodes only events
after those cursors. A missing checkpointed peer, invalid checkpoint, broken
chain, or cursor disagreement stops startup.

## Verify and prune

Verify before and after any retention action:

```bash
synapse-fleet journal verify \
  --state-dir /var/lib/synapse-fleet/hubA --json

synapse-fleet journal prune \
  --state-dir /var/lib/synapse-fleet/hubA \
  --before-checkpoint --json

synapse-fleet journal verify \
  --state-dir /var/lib/synapse-fleet/hubA --json
```

Add repeatable `--peer PEER_ID` arguments to prune a subset. The explicit
`--before-checkpoint` confirmation is mandatory. Prune refuses a missing,
corrupt, stale, or ancestry-mismatched checkpoint. It removes no active suffix
and no segment after the checkpoint's proven head. Repeating it against the
same checkpoint is a verified no-op.

Core 0.99.18 introduced content-bound task parents and payload-free board
conflicts, so an `observed-v1.json` file cannot prove the version-two causal
basis. It is never imported as version two. An unpruned journal can create a
fresh checkpoint from its complete retained history. If a version-one
checkpoint already authorised prefix pruning, restore the complete journal
from backup before upgrading; verification otherwise fails closed on the
unproven compacted base.

The verify report includes `retained_bytes`, `sealed_segment_count`,
`oldest_segment_at`, `base_last_seq`, `checkpoint_cursor`,
`replay_suffix_events`, and `prunable_segments`. Disk capacity planning must
include every peer and the checkpoint itself.

## Schema versions, newer state and rollback

The segment manifest is at version 2 and the checkpoint at version 3. Both
record the journal instance each peer is bound to (`null` while it is unbound),
so a replaced peer journal cannot pass verification against them.

- **Reading older state.** A version-one manifest still reads, with no bound
  instance. A Fleet 0.12.0 checkpoint stays in `checkpoint/observed-v2.json`
  and is read only while `checkpoint/observed.json` does not exist. The next
  checkpoint writes `observed.json`, makes it durable, and only then removes
  `observed-v2.json`. If both files exist after a crash, `observed.json` is read.
- **No fallback.** An `observed.json` that exists but is unreadable, unsafe or
  invalid stops verification. Fleet never reads the older file in its place.
- **Reading newer state.** Every new document names the oldest reader that may
  read it, `min_reader_version`. A document from a newer Fleet whose reader is
  newer than this one is refused, with both versions named. One that declares
  this reader old enough is read as this reader's current version, and its
  unknown top-level fields are dropped on the next write. A newer Fleet declares
  an older reader only when the fields it adds are safe to drop that way.
  Unknown fields on a version this Fleet knows are always refused.
- **Rolling back to Fleet 0.12.0 needs a mirror rebuild.** 0.12.0 reads neither
  the version-two manifest nor `observed.json`. The mirror is derived from the
  peers, so rebuild it:

  ```bash
  systemctl stop synapse-fleet-sync@hubA
  mv /var/lib/synapse-fleet/hubA /var/lib/synapse-fleet/hubA.before-rollback
  # install Fleet 0.12.0, then start it on the same configuration
  systemctl start synapse-fleet-sync@hubA
  ```

  `synapse-fleet sync run --config FILE` on an empty `state_dir` drains every
  peer again from its first retained event. A rebuilt mirror holds only what
  each peer still serves: keep the moved directory until the rebuilt mirror is
  verified, and move it back to roll forward again.

## Interrupted seal and prune recovery

Segment sealing is a per-peer write-ahead filesystem transaction:

1. write and fsync a checksummed `seal-plan-v1.json` naming the exact source
   manifest digest, target manifest digest, and candidate segment record;
2. durably rename `journal/<peer>.jsonl` into `journal/segments/<peer>/<range>.jsonl`;
3. seal the segment file owner read-only (`0400`);
4. atomically install and fsync the updated `manifest.json`; and
5. durably delete `seal-plan-v1.json`.

Fleet checks the peer directory against the manifest before reading sealed
segments. It stops at the first unlisted entry and escapes control characters
in its name. If expected segments are absent, the error names one missing
segment. Preserve the entire directory for inspection in either case.

Every leased or normal journal operation reconciles pending seal recovery and
sweeps verified owner-only (`0600`, single-link regular) stale atomic
temporary files (`.manifest.json.<32-hex>.tmp`,
`.prune-plan-v1.json.<32-hex>.tmp`, `.seal-plan-v1.json.<32-hex>.tmp`) left
behind by a crash inside atomic replacement. Arbitrary unlisted files and any
symlinked, hardlinked, or wrong-mode temp files still fail closed without
deletion. If sealing stopped before the rename, recovery rolls back by
removing `seal-plan-v1.json`; if it stopped after the rename and before
manifest commit, recovery verifies the segment's byte count, SHA-256, decoded
events, and target manifest digest, seals the file read-only, commits
`manifest.json`, and deletes `seal-plan-v1.json`; if `manifest.json` already
matches the target digest, recovery verifies layout agreement and deletes
`seal-plan-v1.json`. Lease-free read-only snapshots report an interrupted seal
as `seal_pending` without mutating disk.

Prune is a per-peer filesystem transaction:

1. write and fsync a checksummed plan naming the exact source manifest,
   target manifest, and segment files;
2. durably rename the covered files into a same-filesystem owner-only
   quarantine;
3. atomically install and fsync the compact target manifest; and
4. delete the quarantined files, directory, and plan with directory fsyncs.

Each durable plan names at most 4,096 segment files and occupies at most 1 MiB.
Filename entries must be canonical strings before duplicate and ordering
checks. Malformed entries and unsupported versions produce fixed domain
refusals through journal readers and the CLI, preserving the damaged plan
and retained journal files for recovery.
Duplicate JSON fields, nonfinite constants, malformed UTF-8, truncated JSON,
and invalid envelope or plan fields also refuse without rewriting the damaged
intent or retained data. A valid envelope whose checksum disagrees with its
plan also refuses. Plans must have exactly one filesystem link: an additional
hardlink refuses through both readers and the CLI without changing either
name's bytes. Restoring the original checksummed bytes or removing the extra
owned link permits normal verified recovery. Both public writer forms refuse to overwrite an
unfinished plan. Reading a missing plan directory creates no journal state.
Native Windows and Linux regression cases exercise actual stored corruption,
registered CLI refusal, and recovery after restoring the original plan bytes.
When a checkpoint covers a larger prefix, Fleet completes multiple ordered
transactions and returns their aggregate removal count. This preserves bounded
recovery metadata without imposing an operator-visible history ceiling. If a
process stops between batches—or crashes after an earlier batch commits its
compact manifest—checkpoint verification still proves the intermediate base
along the manifest's unbroken SHA-256 chain up to the checkpoint's retained
sealed head (`(sealed_last_seq, sealed_chain_sha256)`). Restart, `journal
verify`, checkpoint creation, and re-running `journal prune --before-checkpoint`
all succeed and resume from the remaining covered segments, while rollbacks,
pruning past the checkpoint, and forged chain bases remain refused fail-closed.

Every normal journal read checks for an interrupted plan first. If the source
manifest is still current, Fleet restores every quarantined segment. If the
target manifest is current, it finishes deletion. If the manifest matches
neither state, a file exists in both/neither locations, the plan is corrupt,
or quarantine contains an unplanned entry, recovery fails closed.

Standalone recovery and recovery under a writer lease both stop at the
4,097th quarantine entry. A prune plan can name at most 4,096 segments.
If recovery reports `journal prune quarantine exceeds plan bound`, it leaves
the plan, segments and quarantine intact for inspection.

Preserve a filesystem-level copy of the complete state directory before the
first production prune. Do not hand-edit manifests, checkpoints, plans, or
quarantine contents.

## What is bounded

Rotation bounds the active JSONL file. Checkpoint plus explicit prune bounds
raw retained history and restart replay for a bounded logical state. The
operator's checkpoint/prune cadence determines the maximum number of sealed
segments retained between maintenance windows.

Some coordination state is intentionally grow-only, such as progress notes.
Its checkpoint anchors remain evidence and therefore grow with real semantic
history. Retention does not discard that state or promise constant disk use
for an unbounded logical dataset.
