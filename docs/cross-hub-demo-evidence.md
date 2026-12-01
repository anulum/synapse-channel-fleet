<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Cross-hub signed audit-equality demonstration

This scenario proves one bounded statement: the public view of a source hub
database and a complete Fleet mirror commit to the same RFC 6962 log state, and
two distinct deployment keys attest those commitments. A third machine can verify the two
signatures and equality offline, with only the receipts and public keys.

The shipped script is [`demos/cross-hub/audit_equality.sh`](../demos/cross-hub/audit_equality.sh).
It has three explicit phases so neither a database nor a private signing key
crosses a machine boundary. An installed Fleet environment provides it at
`/opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/audit_equality.sh`.

## What the verdict proves

A positive offline verdict means all of the following passed:

1. both receipt files were regular, at most 1 MiB, stable while read, UTF-8,
   duplicate-key-free strict JSON;
2. both carried a complete Core-compatible Merkle commitment;
3. each commitment had a valid Ed25519 signature from its explicitly supplied
   public key;
4. the source and mirror keys were distinct;
5. both commitments named the same view; and
6. `root`, `tree_size`, `first_seq`, and `last_seq` were equal.

Both roots commit Core's public multi-hub view (`public-v2`) of the rows: a
follower holds only what the owner serves. The view is named inside the signed
commitment, so it cannot be changed without breaking the signature. A raw
commitment, from a Core release receipt or an earlier Fleet receipt, never
equals a viewed one.

`through_seq` is signed but is not an equality field. The source's zero value
means “complete current database”; the mirror normally records the source
receipt's `last_seq` as an explicit prefix boundary. This permits harmless
append-only growth after the source receipt without changing the state being
compared.

The source receipt's `source_id` and mirror receipt's `peer_id` are
transfer-ceremony context. Fleet requires the two labels to agree, but the
standard Core receipt signature covers the Merkle commitment, not those labels.
The trusted public-key distribution and host inventory bind each key to a
machine.

## Prerequisites

- Fleet and its exact pinned Core are installed on the source and mirror hosts.
- The Fleet mirror is complete and unpruned for the source peer. A checkpoint
  whose base sequence is above zero is refused because it cannot reproduce the
  full source log root.
- The Fleet writer is stopped for the mirror phase. `journal merkle` takes the
  same writer lock as the daemon and refuses a live writer.
- Each host has its own receipt key generated once with:

  ```bash
  synapse merkle keygen /etc/synapse/receipt.key
  ```

  Private keys never leave their host.
  Keep `/etc/synapse/receipt.key` on that host. Only the corresponding
  `/etc/synapse/receipt.key.pub` file is transferred to the offline verifier.

## Phase 1 — source hub

Run on the machine that owns the authoritative hub database:

```bash
bash /opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/audit_equality.sh source \
  --db /var/lib/synapse/hub.db \
  --source-id hub-a \
  --signing-key /etc/synapse/receipt.key \
  --out /var/lib/synapse/evidence/hub-a-source.json
```

For an encrypted event store, add the owner-only
`--db-key-file /run/credentials/synapse-db-key` option. The phase calls Fleet's
`journal source-merkle`. It reads the database through the pinned Core's
read-only `EventLogReader`, passes each row through Core's `public_event_view`,
commits the rows with Core's `build_root`, and emits the standard Core
receipt-signature envelope.

Transfer `hub-a-source.json` and the source host's public `.pub` key to the
mirror host. The mirror phase verifies this signature before reading or signing
its journal state.

## Phase 2 — Fleet mirror

Stop the writer for a bounded maintenance window, then run:

```bash
systemctl stop synapse-fleet-sync@hub-b
bash /opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/audit_equality.sh mirror \
  --source-receipt /var/lib/synapse/evidence/hub-a-source.json \
  --source-key /var/lib/synapse/evidence/hub-a-receipt.key.pub \
  --state-dir /var/lib/synapse-fleet/hub-b \
  --peer hub-a \
  --signing-key /etc/synapse-fleet/receipt.key \
  --out /var/lib/synapse-fleet/evidence/hub-a-mirror.json
systemctl start synapse-fleet-sync@hub-b
```

The command first bounds and strictly decodes the source receipt, verifies its
signature against the explicit source public key, and derives its exact
`last_seq` prefix. It then verifies the journal/cursor/segment/checkpoint chain
under the writer lock, rejects any pruned base, gates on the source root, and
signs the resulting mirror commitment. A mismatch exits non-zero even though
the negative signed receipt is retained for diagnosis.

Transfer these four public artefacts to the offline machine:

- source receipt;
- mirror receipt;
- source host `.pub` key; and
- mirror host `.pub` key.

## Phase 3 — offline verifier

No database, Fleet state directory, hub connection, or private key is used:

```bash
bash /opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/audit_equality.sh offline \
  --source-receipt ./hub-a-source.json \
  --mirror-receipt ./hub-a-mirror.json \
  --source-key ./hub-a-receipt.key.pub \
  --mirror-key ./hub-b-receipt.key.pub \
  --out ./audit-equality-verdict.json
```

The verdict is written mode `0600` only after both signatures and the equality
gate pass. Tampering, a swapped or untrusted key, reuse of one key on both
machines, malformed receipt data, or unequal commitments produces no positive
verdict.

## Reproducible captured boundary

`tests/test_cross_hub_audit_equality.py` runs the shipped Bash script through all three
real command-line phases. It creates a real Core `EventStore`, persists the
same events through a real `PeerJournal`, generates two real Ed25519 deployment
keys, lets both logs grow after the source receipt, verifies the signed prefix
offline, checks owner-only output modes, then tampers with the mirror commitment
and proves the script removes the refused output. The dedicated receipt and
Merkle test modules cover malformed files, sequence bounds, key mix-ups,
signature failure, retention refusal, and writer-lock refusal.

This local real-file replay verifies the implementation and transfer contract.
It is **not** the final cross-hub marketing evidence: a captured source-host → separate
mirror-host → offline-laptop run is still required before claiming that the
multi-machine audit-equality scenario itself is complete.
