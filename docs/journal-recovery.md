<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Journal integrity and recovery

The Fleet daemon retains one bounded active JSONL suffix, an ordered chain of
immutable JSONL segments, and one decimal cursor per peer. It treats those raw
events as evidence and the cursor as a resume marker. The daemon starts only
when strict decoding and checksum-chain verification prove that each cursor
equals its segmented journal tail. A versioned checkpoint may prove a compacted
prefix and seed restart from only the retained suffix.

## State directory anatomy

The service owns one external state root per fleet identity. No daemon state
belongs in the source checkout.

```mermaid
flowchart TD
    ROOT["state root<br/>/var/lib/synapse-fleet/&lt;identity&gt;"]
    ROOT --> LOCK[".synapse-fleet.writer.lock<br/>kernel-backed single-writer lease"]
    ROOT --> STATUS["status.json<br/>atomic per-peer sync snapshot"]
    ROOT --> FORWARD["claim-forward-status.json<br/>atomic operator counters"]
    ROOT --> CURSOR["cursor/&lt;peer&gt;.cursor<br/>exact durable resume sequence"]
    ROOT --> JOURNAL["journal/&lt;peer&gt;.jsonl<br/>mutable active suffix"]
    ROOT --> SEGROOT["journal/segments/&lt;peer&gt;/"]
    SEGROOT --> MANIFEST["manifest.json<br/>checksummed ordered chain"]
    SEGROOT --> SEALED["&lt;range&gt;.jsonl<br/>immutable mode-0400 segments"]
    SEGROOT --> PRUNE["prune-plan-v1.json + .prune-quarantine-v1<br/>explicit retention only"]
    ROOT --> CHECKPOINT["checkpoint/observed-v2.json<br/>checksummed causal fold basis and chain proofs"]
```

The cursor is not evidence by itself. A healthy peer requires the active suffix,
every retained segment, the manifest chain, any checkpoint ancestry, and the
cursor to agree. `status.json` and claim-forward counters are replaceable
operator projections; they never repair or override the evidence chain.

## Persistence order

For every fetched page, the daemon:

1. validates the complete batch without coercing field types;
2. appends the JSONL bytes and fsyncs the journal;
3. fsyncs the journal directory;
4. writes the verified tail to a unique owner-only cursor temporary file;
5. fsyncs and atomically replaces the cursor; and
6. fsyncs the cursor directory.

When either configured rotation threshold is reached, Fleet durably renames
the active file into the peer's segment directory, changes it to owner-read-only
mode, and atomically replaces the checksummed manifest. Checkpoint creation
force seals a non-empty suffix before recording its chain proof.

Shared metadata replacements for manifests, checkpoints, prune plans, and
operator status hold one no-follow, owner-validated parent-directory descriptor
from temporary-file creation through replacement, cleanup, and directory fsync.
A concurrent rename or symlink substitution of the configured state path cannot
redirect those writes into a different directory.

Their readers retain the same validated parent-directory descriptor through the
bounded owner-only leaf read and stable metadata recheck. Replacing a configured
path with a different ordinary owner directory therefore cannot crosswire a
validated manifest, checkpoint, prune plan, or status snapshot.

The active journal and cursor readers apply the same rule: leaf presence and
bounded content are obtained beneath one held owner-directory descriptor, so a
same-owner parent replacement cannot redirect evidence or its resume marker
between validation and content read.

Complete peer reads open one owner-validated state-root descriptor and open the
journal, cursor, segment root, and peer-segment descendants relative to it.
Manifest, directory enumeration, sealed files, active suffix, and cursor
agreement therefore share one state-root generation even if the configured path
is replaced and later restored during the transaction.

Peer appends retain that same whole-root custody after preflight. The active
suffix append, cursor temporary and replacement, and any threshold-triggered
segment rename, mode seal, and manifest replacement all resolve beneath the
held root. Replacing the configured state path, including replacing it and then
restoring it before the transaction returns, cannot redirect any of those
writes into the replacement tree.

Peer discovery uses bounded descriptor-relative enumeration under one held
owner state root as well. Journal leaves, cursor leaves, and peer segment
directories therefore contribute identities from one root generation. Matching
journal or cursor names must be regular leaves, peer segment entries must be
owner-only directories, and each directory refuses more than 4,097 entries.

Checkpoint verification, creation, and replay-plan derivation each retain one
state-root descriptor for their complete transaction. Checkpoint bytes, peer
selection, raw segment/cursor proofs, forced suffix sealing, checkpoint
replacement, and final read-back all resolve beneath that root. Retention
recovery runs before root acquisition; after acquisition, configured-path
replacement or ABA restoration cannot redirect the checkpoint result.

Any failure stops the operation. The cursor never advances before journal data
is durable. A crash after the journal fsync but before cursor replacement can
leave the cursor behind; startup detects and refuses that state.

The daemon holds an abstract Unix socket bound to its effective-user and
configured absolute state-root identity for its full lifetime. All writers of
one Fleet identity must share a network namespace; running them in separate
network namespaces needs an independently provisioned, non-replaceable host
lock before activation. The daemon also retains the validated state-root
descriptor and its `.synapse-fleet.writer.lock` flock. The latter refuses an
older writer during an upgrade, so stop and verify every old writer first.
Neither kernel lock leaves a stale ownership claim after process death; file
contents remain bounded diagnostic metadata only. A moved or replaced root or
ancestor stops protected work. The daemon checks the configured path before
each protected operation and on a half-second idle heartbeat. Status and
observed export include a versioned writer-generation field when produced by
an active daemon; an absent field is not proof of a current generation.

## Verify state

Stop the daemon so the command can take the same writer lock:

```bash
systemctl stop synapse-fleet-sync@hubA
synapse-fleet journal verify \
  --state-dir /var/lib/synapse-fleet/hubA --json
```

Omit `--json` for one line per peer. Add repeatable `--peer PEER_ID` arguments
to limit the inspection. The command exits zero only when every selected
journal is healthy.

`synapse-fleet doctor` also performs the strict `cursor == segmented tail`
read for each configured peer and reports `journal_ok=false` with a bounded
corruption warning when it fails. Doctor is the live posture summary; it does
not take the maintenance lock or expose repairability details. Its health result
also requires current daemon status (300 seconds by default). Missing, stale,
future-dated, or wrong-identity status produces a separate local finding even
when the journal and live peer probe are healthy; see
[deployment diagnosis](public-api.md#deployment-diagnosis). Stop the daemon
and use `journal verify` for the authoritative per-peer anatomy, exact status,
tail/cursor values, retention telemetry, and safe next action.

For decoded state, the report also exposes exact retained bytes, sealed segment
count, oldest retained segment timestamp, compact base sequence, checkpoint
cursor, restart suffix event count, and checkpoint-prunable segment count.

## Signed audit equality

With the daemon stopped, `journal merkle` can commit a complete peer mirror to
the same RFC 6962 root representation used by Core:

```bash
synapse-fleet journal merkle \
  --state-dir /var/lib/synapse-fleet/hubA \
  --peer hubB --through 420 \
  --expect SOURCE_ROOT \
  --signing-key /etc/synapse-fleet/receipt.key \
  --json
```

The action takes the writer lock and runs the same strict journal, segment,
cursor, and checkpoint verification as recovery inspection. It refuses a
checkpoint-pruned base because a retained suffix cannot masquerade as the full
source log. The signature uses Core's standard Ed25519 receipt commitment
envelope, so the public key from `synapse merkle keygen` verifies it offline.
For the transfer ceremony, replace manual `--through`/`--expect` with
`--source-receipt FILE --source-key FILE`; Fleet bounds and authenticates the
source receipt before deriving either value.

`journal source-merkle` derives and signs the source commitment directly from a
Core hub database; its optional `--db-key-file` supports the encrypted event
store. `journal audit-equality` then reads only the two receipts and two public
keys. It requires distinct deployment keys, valid signatures, and equal root,
tree size, and sequence bounds. See
[D3 signed audit equality](d3-demo-evidence.md) for the complete transfer
ceremony and its evidence boundary.

The report uses four statuses:

- `healthy`: strict journal tail and cursor agree;
- `cursor_ahead`: cursor exceeds the verified tail and may move backward;
- `cursor_behind`: journal contains a verified suffix beyond the cursor;
- `corrupt`: journal or cursor bytes cannot be decoded exactly.

## Repair an ahead cursor

First preserve the complete state directory, including ownership, modes, and
all journal bytes. Then run:

```bash
synapse-fleet journal repair-cursor \
  --state-dir /var/lib/synapse-fleet/hubA \
  --peer hubB --json
```

Every explicit `--peer` selector must name one peer already represented by the
retained cursor, journal, or segment state. Unsafe, duplicate, and absent peer
ids fail before the command creates or locks a mutable journal layout. Omit the
selector from `journal verify` or `journal prune` to operate on all retained
peers.

The command re-verifies the journal under the writer lock, moves only an ahead
cursor backward to the verified tail, durably replaces the cursor, and verifies
the postcondition. It never truncates, rewrites, or deletes a journal event. A
healthy cursor is a no-op.

## Refused states

Do not hand-edit a behind cursor forward. The daemon cannot prove from the two
files alone which higher-level processing completed before the crash. Preserve
the state directory and either restore a known-consistent backup or retain the
directory for investigation and resynchronise into a new empty state directory
after confirming that the peer still retains the required history.

For corrupt or unreadable state, preserve the original bytes and file metadata.
Restore a known-consistent journal/cursor pair or escalate for forensic review.
The cursor-repair command intentionally provides no truncate, delete, or
invent-event operation. The separate explicit retention command removes only
immutable files proven by a verified checkpoint. Follow
[Bounded journal segments and explicit retention](journal-retention.md) for
its backup, checkpoint, prune, telemetry, and interrupted-transaction contract.

After a healthy verification, restart the daemon and inspect its status:

```bash
systemctl start synapse-fleet-sync@hubA
synapse-fleet sync status \
  --state-dir /var/lib/synapse-fleet/hubA --json
```
