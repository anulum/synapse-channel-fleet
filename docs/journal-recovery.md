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
    SEGROOT --> MANIFEST["manifest.json<br/>checksummed ordered chain and bound journal instance"]
    SEGROOT --> SEALED["&lt;range&gt;.jsonl<br/>owner-only read-only segments"]
    SEGROOT --> PRUNE["prune-plan-v1.json + .prune-quarantine-v1<br/>explicit retention only"]
    ROOT --> CHECKPOINT["checkpoint/observed.json<br/>checksummed causal fold basis, chain proofs and bound instances"]
```

The cursor is not evidence by itself. A healthy peer requires the active suffix,
every retained segment, the manifest chain, any checkpoint ancestry, and the
cursor to agree. `status.json` and claim-forward counters are replaceable
operator projections; they never repair or override the evidence chain.

Writer shutdown rejects new operations and waits for already borrowed roots
to leave their scopes before releasing writer exclusion. A kernel error while
closing a borrowed descriptor still releases its operation accounting and
propagates the error. It cannot leave shutdown waiting on a completed operation.
Platform tests exercise concurrent draining, competing-writer refusal and
recovery after an actual invalid-descriptor close without replacing OS calls.

Writer admission refuses a diagnostic lock leaf that is a directory, has
multiple hard links or redirects through a symbolic link. Refusal preserves
the existing journal and the independent target's bytes. Remove the unsafe
leaf before acquiring a replacement writer; the replacement retains and
extends the original event history.

`PeerJournal.inspect_readonly(peer_id)` observes cursor and journal integrity
under one held state root without creating layout, repairing cursors or
recovering prune intent. A missing root or layout without retained peers is
an empty mirror with cursor and tail zero. An incomplete layout containing
peer data remains an integrity failure. Unlike `inspect`, this observation
never performs recovery.
`inspect_readonly_many(peer_ids)` shares one held root and one bounded inventory
across the requested peers; duplicate identifiers share one report. An empty
request performs no filesystem observation. Invalid caller identifiers remain
input errors, while malformed names in retained inventory are integrity errors.

The unleased readers (`synapse-fleet doctor`, `build_observed_view`, the
pool feed's mirrored events and `incident timeline --state-dir`) take no
writer lease and change nothing. Each opens the state root once and reads the
daemon status, the checkpoint, the cursors and the segments through that one
held directory, so a root replaced at its path after the open is not followed.
A missing state directory is an empty mirror and is not created. An existing
one must be effective-user-owned mode 0700, the same custody `doctor` always
required. A directory with a wider mode is refused as it is, never tightened.
These reads never complete an interrupted prune: the observed view and the
mirrored-event feed refuse it with an integrity error that names the peer, the
incident
timeline names it as a problem, and doctor reports `journal_ok=false` for that
peer. The running sync daemon, or `synapse-fleet journal verify` with the
daemon stopped, recovers it.

### Native Windows state

The native backend uses local drive directories, protected current-user/SYSTEM
ACLs, descriptor-relative file operations, and kernel writer exclusion. It
refuses junctions, symbolic links, and other reparse objects in the state path.
UNC and device paths require a separately qualified storage profile.

Receipt publication is new-only. A failed storage write removes the unpublished
file through its retained native handle; an existing receipt is preserved.
The permanent storage-pressure test uses an isolated 64 MiB NTFS virtual disk
on Windows and a child-local file-size limit on Linux. It verifies the actual
OS refusal, absence of partial evidence and a successful subsequent receipt
round trip on the same path. The Windows fixture maps its exact image to a new
non-system disk before formatting, then detaches it and checks the original
disk inventory. Running that Windows test requires an administrator account
and the native Storage cmdlets; it never changes capacity on an existing disk.
Write refusal does not establish flush-failure or physical-federation readiness.

A Windows parent handle opened with read sharing only prevents publication
that requires a writable view of that same directory. Receipt preflight can
still succeed: it checks path safety and occupancy, not future write access.
The writer reports the native sharing refusal without publishing a partial
receipt or changing existing evidence. After the reader releases its handle,
publication can be retried. A POSIX shared advisory directory lock does not
deny this publication; the permanent platform test verifies both behaviors
and the release of the fixture's actual handle.

New native owner directories pass their current-user/SYSTEM grants to child
files and directories. This keeps files created by Core and SQLite private
from creation, including row-authentication keys and database sidecars.
Files created through Fleet retain their own explicit protected ACLs.
Existing directories keep their recorded ACLs; this does not repair previously
created keys or databases. Qualify an existing root before introducing another
file creator, and preserve failed recovery evidence when preparing a new root.

Native operator snapshots permit atomic publication while a reader retains
an older complete generation. The reader shares deletion while denying in-place
writes. The snapshot publisher uses [Windows replacement semantics for open
files](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information).
Both the path-based and held-directory writers preserve that boundary. The
reader still verifies object identity, owner access, permissions, size and
modification time; replacement may remove the old filename without changing
its held bytes. A dashboard can therefore finish reading the old generation
while the daemon publishes the next one. Use its recorded timestamp and writer
generation when assessing freshness. Configuration inputs and durable journals
retain their existing file-sharing and integrity policies.

Daemon startup and operator status reads use the same retained root for
`status.json` metadata and data on both platforms. An absent snapshot means
the first cycle has not published one; it does not create files or reset peer
cursors. Existing snapshots must still satisfy owner custody, single-link,
byte-bound and schema checks before they can restore observations or appear
in the dashboard.

For deployment readiness, use `synapse-fleet health --config FLEET_JSON --json`.
It checks the configured peers and the current status snapshot. The
`health --state-dir` report counts retained local mirror state; an empty
mirror can be green while a configured peer is failing. Dashboard readiness
must use the configured report, including missing journals and stale status.

Native sealing, checkpoint pruning and transaction recovery use held directories
with or without an active writer lease. Standalone `recover_prune` also validates
and retains its peer directory. A held directory does not grant a writer lease.
Sealed files are read relative to their validated parent, so a deep local state
path does not require an absolute Win32 file lookup. Both prune profiles retain
the same manifest, checkpoint and custody checks.

Creation prepares the owned directory namespace to keep case-distinct peer
identities separate. Reading an existing directory never enables this Windows
attribute. An uninitialised native directory is refused; explicitly initialise
an empty state directory before reading it.
Windows [requires an empty directory for this attribute change](https://learn.microsoft.com/en-us/windows/wsl/case-sensitivity).
Preserve its
contents and migrate them deliberately to a prepared state root; Fleet does
not rename or move existing evidence automatically.

Concurrent directory creators reopen a published component and verify its
custody. A competing link or file is refused before traversal or mutation of
its target. Operator interfaces, including the dashboard, should show these
custody and migration errors instead of reporting an empty or healthy fleet.

Path-based configuration and trust-input reads on Windows allow concurrent
readers while withholding write and delete sharing. A competing writer or
rename must wait until the input reader releases its handle. These temporary
file exclusions grant no journal writer lease. On POSIX, the kernel permits
write access and renaming an open file; Fleet rechecks the held descriptor's
metadata before accepting its bytes. Operators should finish configuration
updates before starting a read and retry an unavailable input after the
competing operation has finished.

Owner-only path reads repeat the native SID/DACL proof before accepting the
input bytes. A permission change after the file metadata check is still
refused. Restore owner-only access and finish the update before retrying the
configuration or trust-input read.

Windows input paths must retain their exact case when compared with the path
resolved from the held file handle. Equivalent local paths, including an
existing `directory/../file` traversal and the extended DOS prefix, can identify
the same file. A symbolic-link leaf, junction parent, or differently cased
resolved path is refused before returning bytes. Use the canonical path in
configuration and surface the refusal in operator interfaces.

For owner-only inputs, use a fully normalised path with the extended DOS
prefix. Combining that prefix with `..` traversal can fail the native owner
proof even when a regular-file read resolves the file. The owner-only reader
keeps the refusal; retry with the canonical path.

UNC configuration and trust-input reads also require an accessible share and
the same native owner proof. Fleet leaves share configuration to the operator.
Journal storage retains its separate local-drive capability requirements.

Owner-directory creation prepares the requested final directory. If a parent
will also be opened independently as an owned directory, initialise that parent
explicitly while it is empty; creating a deeper child does not prepare every
intermediate directory for independent owner-directory access.

On both POSIX and Windows, path-based segment rename, removal and read-only
sealing retain validated owner-directory descriptors through the mutation and
directory flush. A redirected parent is refused before changing its target;
sealing also refuses a linked leaf or a multiply linked file. Explicit
`missing_ok` removal treats an absent parent as complete without creating it.

## Persistence order

On POSIX and Windows, standalone `recover_prune` keeps the peer directory
open while it checks the plan, manifest and quarantine and restores or
removes segments. It uses the same [quarantine limit](journal-retention.md)
as recovery under a writer lease. Callers still need exclusive access while
recovering a journal.

Held-directory storage calls accept one literal leaf name. Empty or special
names, absolute paths, nested paths, parent traversal, and NUL characters are
refused before metadata lookup or mutation. Atomic replacement, rename,
removal, and sealing use the same literal-name requirement. An invalid cursor name is an error, including
when it would point to a missing file; it is never reported as a zero cursor.
Metadata reads also verify that the retained parent descriptor names a
directory. A regular-file parent is an error, never an absent journal or
zero cursor, on both POSIX and Windows.

Cursor replacement accepts an exact non-negative integer with at most 32
decimal digits. Booleans, negative values and larger integers are refused before
creating a temporary file, preserving the previous cursor and journal. Both
path-based and held-directory writers enforce the same boundary.

Appending to a full active journal refuses before writing another byte and
leaves its cursor unchanged. Preserve the journal for inspection and use the
documented retention or recovery procedure before retrying; increasing a
cursor does not repair a full or unreadable journal.

Append also refuses a journal owned by another UID or SID, even when its file
permissions otherwise allow the process to write. The refused append preserves
the file's bytes and ownership. Restore the intended owner before retrying;
the dashboard should report a custody error while retaining the existing journal.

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

Sealed segment reads require POSIX mode `0400`, or an owner-protected
Windows file with its native read-only attribute set. Both public segment
readers validate protection on the opened file descriptor; Windows attributes
are checked before and after reading. Removing that attribute causes a refusal
even when the checksum still matches. An owner can change protection later,
so the checksum and manifest chain remain required integrity checks.

Shared metadata replacements for manifests, checkpoints, prune plans, and
operator status hold one no-follow, owner-validated parent-directory descriptor
from temporary-file creation through replacement, cleanup, and directory fsync.
A concurrent rename or symlink substitution of the configured state path cannot
redirect those writes into a different directory.

A mutation can become visible before its final directory flush fails. A refusal
therefore does not guarantee that the previous namespace or metadata generation
is still present. For example, a native read-only directory view can permit a
replacement, rename, removal, or seal and then refuse its directory flush.
Operators should revalidate the journal's actual state through its owning
recovery interface before continuing. The dashboard should distinguish this
unconfirmed durability from a custody refusal before mutation, and must not
report either state as a successful durable commit.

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

The standalone `read_segment_state` function keeps one peer directory open
for the manifest, directory listing and all sealed files. Replacing its path
during a read cannot redirect those file reads. The caller supplies the
active journal path separately. Use `PeerJournal` for a complete read under
one state root.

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
The limit includes every enumerated entry, including names that do not match a
journal or cursor suffix. Exactly 4,097 entries are accepted; the next entry
produces an integrity error. A matching entry that disappears before metadata
lookup also stops discovery instead of silently omitting that peer. These
discovery refusals preserve existing event and cursor bytes. After the invalid
layout or transient race is resolved, enumerate and verify again before
resuming writes. Dashboard inventory must report this refusal as unavailable
data rather than an empty, healthy peer list.

Windows discovery also refuses an NTFS name containing an unpaired UTF-16
code unit. The native enumerator reports a fixed OS refusal; peer discovery
reports the affected directory as unreadable. It preserves the held directory,
existing events and cursors, and the offending leaf. It never returns a
partial or healthy empty inventory. Resolve the invalid owned filename and
verify discovery again before resuming inventory-based operations. POSIX scans
retain native byte names; unrelated names without a journal or cursor suffix
remain ignored, subject to the same directory-entry bound.

Checkpoint verification, creation, and replay-plan derivation each retain one
state-root descriptor for their complete transaction. Checkpoint bytes, peer
selection, raw segment/cursor proofs, forced suffix sealing, checkpoint
replacement, and final read-back all resolve beneath that root. Retention
recovery runs before root acquisition; after acquisition, configured-path
replacement or ABA restoration cannot redirect the checkpoint result.

Encoded checkpoints are bounded to 8 MiB. A larger valid fold is refused before
replacement, preserving the previous checkpoint. Retain the full journal and
resolve the reviewed checkpoint-size policy before pruning. Missing checkpoint
directories and leaves return absence without creating files or directories;
the public writer can subsequently create and persist the first checkpoint.
A directory in place of the leaf or an OS metadata
access denial produces an integrity error. Neither result proves a usable
checkpoint for retention.

The public diagnostic read option `recover=False` still enforces segment
integrity. It refuses a pending prune-plan entry without executing or removing
the plan. Normal recovery additionally validates that plan's content. Preserve
pending intent when investigating either refusal.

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

## The public view in the mirror

A peer hub serves its journal through Core's public multi-hub view, which Fleet
journals as `public-v3`. Claim snapshots arrive without their private
accounting, and operation records without their request key. Every kind no
follower reads arrives as the constant stub `{"_withheld": "public-v3"}`. Rows
journalled before this release were made under `public-v2`; they stay as they
are, and Fleet tells the two apart by the one field that differs (see
[mirrors on the public view `public-v3`](core-compatibility.md#mirrors-on-the-public-view-public-v3)). A hub that predates
the view, any release before 0.99.66, served its rows raw. Fleet holds and reads
only the view:

- **Journalling.** The drain journals the view of every row of a kind this Core
  knows, including rows from a hub that still serves them raw. A kind this Core
  does not know is journalled exactly as served. Only a newer hub can send such
  a kind, and that hub has already applied its own view. This rests on Core
  never removing an event kind: a hub that predates the view can only send kinds
  this Core knows, so every one of its rows is journalled as its view.
- **Following.** The follower fingerprints and folds the view of every row. A
  row first mirrored raw, then served again as a view, is the same event and
  not an equivocation. When a lagging follower re-reads rows the mirror already
  holds, the drain compares their views.
- **Checkpoints.** A checkpoint anchors and folds the view; a kind this Core
  does not know stays an opaque anchor as served. The first checkpoint written
  after an upgrade removes every private field from the anchors and the fold.
  A checkpoint an older Fleet wrote with raw anchors still verifies and seeds a
  replay.
- **Readers.** `synapse-fleet health`, pool advice, the ops mirror checks, the
  observed view and the federated OTel export read every row through the view.

Sealed segments are immutable, so rows an older Fleet journalled raw keep their
private fields on disk, although no reader shows them. To re-mirror such a peer
in the view only, clear it with `journal rebind-peer` as described in
[Rebind a replaced peer](#rebind-a-replaced-peer). A bound peer is confirmed with
its bound instance (`--expected-instance`), which the same hub journal still
reports. Its next sync then mirrors it again from sequence one.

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

With the daemon stopped, `journal merkle` can commit the public view of a
complete peer mirror to the same RFC 6962 root representation used by Core:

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
store. Both sides commit the public view: a follower holds only what the owner
serves, so equality means that the mirror holds exactly that view. Each root is
Core's `build_root` over the viewed rows, with Core's leaf rule unchanged.

Receipts are at `schema_version` 2 and name the view inside the signed Merkle
commitment (`"view": "public-v3"`, or `"public-v2"` for a range that holds
immediate receipts without their dead-letter flag), so relabelling a receipt breaks its
signature. A receipt from an earlier Fleet (`schema_version` 1), or a Core
release receipt, names no view and commits the raw journal.

`journal audit-equality` then reads only the two receipts and two public
keys. It requires distinct deployment keys, valid signatures, the same named
view, and equal root, tree size, and sequence bounds. It refuses a viewed source
against a raw mirror and a raw source against a viewed mirror, even when the
roots agree, and it refuses a view this Fleet does not commit. Two raw receipts
written before the view still verify each other. `journal merkle
--source-receipt` refuses a raw source receipt before it reads the mirror. See
[Cross-hub signed audit equality](cross-hub-demo-evidence.md) for the complete transfer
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

## A replaced peer journal

Each mirrored peer is bound to the journal instance its hub's store reports on
the first completed fetch. Fleet records that instance in the peer's segment
manifest before it appends any event of that page, and every later page, an
empty one included, must report the same instance.

When a peer hub's journal is replaced, for example restored from a backup or
recreated under the same hub id, its sequence restarts and it reports another
instance. Reading it past the old cursor would silently skip every row below
that cursor, so Fleet refuses that peer instead:

- nothing of the page is appended, and the cursor does not move;
- `status.json` records the failure for that peer, naming both instances and
  their floors, and the peer backs off as after any failed attempt;
- every other peer keeps syncing.

A bound peer that stops reporting an instance is refused the same way. A peer
whose Core sends no instance, any release before 0.99.65, stays unbound. A
restart never clears a binding; only an explicit operator rebind of that peer
does.

### Rebind a replaced peer

First confirm with the peer hub's operator that its journal really was
replaced. Then stop the daemon, run `synapse-fleet journal verify` so that an
interrupted seal or prune is recovered and leaves no stray file the rebind
would refuse to read, and rebind only that peer, naming the bound instance
exactly as the refusal printed it:

```bash
systemctl stop synapse-fleet-sync@hubA
synapse-fleet journal verify --state-dir /var/lib/synapse-fleet/hubA
synapse-fleet journal rebind-peer \
  --state-dir /var/lib/synapse-fleet/hubA \
  --peer hubB \
  --archive-dir /var/lib/synapse-fleet/rebind-hubB-2026-12-01 \
  --expected-instance <instance named in the refusal> \
  --reason "hubB restored from its 2026-11-30 backup" --json
systemctl start synapse-fleet-sync@hubA
```

The command takes the writer lease and refuses while the daemon runs. It works
in this order, each step durable before the next:

1. It copies every file of that peer, and the checkpoint, into the archive
   directory one file at a time, so it holds no more than one segment in memory,
   and writes `rebind-record.json` last. The record holds the previous instance,
   cursor and segment count, the checkpoint action, the reason, and each copied
   file's size and SHA-256. An archive without the record is incomplete.
2. It leaves the checkpoint alone when it does not cover the peer. It removes the
   checkpoint when the peer was its only member, and otherwise rebuilds it over
   the other peers from their first events, keeping their bindings.
3. It removes the peer's cursor, its active journal and its segment directory.

Afterwards `synapse-fleet journal verify` passes, and the next sync reads the
peer from its first event and binds the new instance. The command never writes
`status.json`.

It refuses, before changing anything, in each of these cases:

- `--expected-instance` is missing or wrong for a bound peer, or given for an
  unbound one;
- the archive path exists, lies inside the state directory, or is reached
  through a symbolic link;
- a prune or seal of the peer, or of a peer the checkpoint covers, is
  unfinished (run `synapse-fleet journal verify` first);
- **another peer the checkpoint covers was pruned against it.** Its history
  before the prune is gone, so the combined checkpoint cannot be rebuilt
  without it. Move the whole state directory aside instead, as for a rollback
  rebuild, and resync every peer into a new one.

If the command is interrupted, run it again with a new `--archive-dir`. It
completes the rebind, or names why it cannot: for example, once the segment
manifest is already gone, the peer is no longer bound and the rerun needs no
`--expected-instance`.

## Check a restored snapshot before it acts

A backup brings back an older state. Before a node that was restored from one
decides anything, compare the epoch inside the snapshot with the epoch that you
keep outside the backup, the fence:

```bash
synapse-fleet journal authority --operation claim --snapshot-epoch 41 --fence-epoch 42
```

The command reads no file and changes nothing. It answers from the two numbers
and the written profile of the operation:

| Operation | Who decides | During a partition | Without a network |
| --- | --- | --- | --- |
| `claim`, `release` | the owner hub | refused | refused |
| `spend_reserve` | the owner hub | an operator has to decide | refused |
| `journal_verify` | the local node | allowed | allowed |

A snapshot older than the fence is refused as `restored_backup`, one that is
newer as `unissued_epoch`. Add `--partitioned` when the deciding node cannot
reach the others, and `--offline` when it has no network. The exit status is 0
when the snapshot may decide, 1 when it is refused, and 2 for an unknown
operation or an epoch out of range.

## Ask whether an interrupted change already happened

After a crash it can be unclear whether a deployment, a push or a migration was
finished. This command looks for the evidence and does not repeat the change:

```bash
synapse-fleet journal recovery --kind deployment --path /srv/app/releases/42
synapse-fleet journal recovery --kind commit --repository /srv/app/source --rev v1.4.0
synapse-fleet journal recovery --kind migration --database /srv/app/state.db --migration-id 0042
```

- `deployment` looks for a regular file named `DEPLOYED` in the directory.
- `commit` asks whether a remote-tracking branch of the repository contains the
  commit. It fetches nothing, so fetch first.
- `migration` looks for the identifier in the column `id` of the table
  `schema_migrations`. It opens the SQLite file read-only.

The answer names the evidence that was read, whether the change was found there,
and what may follow: nothing when it already happened, otherwise one run by an
operator.

## Refused states

Journal records, checkpoints, segment manifests and prune plans limit JSON
to 512 nested containers for encoding and decoding. This keeps the
corruption verdict consistent across Python versions.

Journal and checkpoint refusals use authored messages. Verification retains the
peer and journal line where useful, while filesystem paths, parser diagnostics
and underlying exception text stay out of command errors and JSON reports.
Non-finite JSON numbers remain an explicit refusal. JSON nesting beyond the
runtime parser limit is also refused without a traceback. This applies to
journal events, manifests, checkpoints, prune plans and daemon status snapshots;
refusal preserves the original document for investigation. A failed directory setup
reports `cannot create peer-journal layout`; preserve the original state and
inspect its ownership, permissions and directory layout before retrying.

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

Cursor repair verifies consistency again after the cursor write. If another
write leaves the readback inconsistent, repair reports an integrity error;
successful file I/O alone is insufficient. A dashboard must present repair as
successful only after the authoritative consistency check succeeds.

After a healthy verification, restart the daemon and inspect its status:

```bash
systemctl start synapse-fleet-sync@hubA
synapse-fleet sync status \
  --state-dir /var/lib/synapse-fleet/hubA --json
```
