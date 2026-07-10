<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Journal integrity and recovery

The Fleet daemon retains one append-only JSONL journal and one decimal cursor
per peer. It treats the journal as evidence and the cursor as a resume marker.
The daemon starts only when strict decoding proves that each cursor equals its
journal tail.

## Persistence order

For every fetched page, the daemon:

1. validates the complete batch without coercing field types;
2. appends the JSONL bytes and fsyncs the journal;
3. fsyncs the journal directory;
4. writes the verified tail to a unique owner-only cursor temporary file;
5. fsyncs and atomically replaces the cursor; and
6. fsyncs the cursor directory.

Any failure stops the operation. The cursor never advances before journal data
is durable. A crash after the journal fsync but before cursor replacement can
leave the cursor behind; startup detects and refuses that state.

The daemon also holds `.synapse-fleet.writer.lock` for its full lifetime.
The operating-system lock is authoritative and clears automatically when the
process exits or is killed. The file contents provide bounded owner and process
diagnostics only, so stale metadata cannot strand the state directory.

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
The maintenance command intentionally provides no truncate, delete, or
invent-event operation.

After a healthy verification, restart the daemon and inspect its status:

```bash
systemctl start synapse-fleet-sync@hubA
synapse-fleet sync status \
  --state-dir /var/lib/synapse-fleet/hubA --json
```
