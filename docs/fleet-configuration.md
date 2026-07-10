<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Versioned Fleet configuration and peer credentials

Use one versioned JSON document for a long-running daemon:

```bash
synapse-fleet config validate /etc/synapse-fleet/hubA.json
synapse-fleet sync run --config /etc/synapse-fleet/hubA.json
```

The complete deployable example is
[`deploy/fleet.example.json`](../deploy/fleet.example.json). JSON is
non-secret: a bearer value is never valid in this document.

## Version 2 schema

The root object has exactly these fields:

| Field | Contract |
| --- | --- |
| `version` | Integer `2`; booleans and unknown versions fail. |
| `local_id` | Non-empty identity presented to every peer. |
| `state_dir` | Durable mirror/status directory; relative paths resolve beside the JSON file. |
| `licence_file` | Owner-only offline signed licence; a path or `credential:NAME`. |
| `licence_trust_store` | Operator-controlled Ed25519 public-key trust store. |
| `scheduler` | Exact bounded-work object described below. |
| `journal` | Optional exact rotation limits; bounded defaults apply when omitted. |
| `peers` | Non-empty ordered list with unique peer IDs. |

`scheduler` requires positive `max_concurrency`, `max_pages`, `max_events`,
and finite positive `max_peer_seconds`. No string or boolean coercion occurs.

`journal`, when present, requires positive integer `segment_max_bytes` and
`segment_max_events`. Fleet seals the active peer journal when either limit is
reached. Omitting the object uses 16 MiB and 50,000 events. Rotation never
deletes evidence; checkpoint creation and prune are explicit maintenance
commands documented in
[Bounded journal segments and explicit retention](journal-retention.md).

Each peer requires:

| Field | Contract |
| --- | --- |
| `id` | Unique non-empty peer/journal ID. |
| `uri` | `ws://` or `wss://` URI. |
| `interval` | Finite positive seconds after a successful/partial cycle. |
| `limit` | Integer transport page limit from 1 through 10,000. |

Optional peer fields are:

- `token_file`: owner-only bearer source described below;
- `trust`: an exact object containing `config` and `federation_store` paths.

Trust references are per peer. Multiple peers may point to the same pair; the
runtime shares one live loader while still applying the correct peer ID. A
peer without `trust` is deliberately ungated, which is appropriate only on an
open local/trusted network.

Unknown fields, duplicate JSON keys, duplicate peer IDs, non-finite numbers,
missing required fields, and inline fields named `token`, `secret`,
`password`, or `bearer` fail before daemon construction. Diagnostics name the
field and peer, never its value.

Before token or trust inputs are read, Fleet verifies the licence signature,
product, tier, validity interval, signing-key revocation, and configured hub
count entirely offline. See
[Offline Fleet licence verification](licence-verification.md) for the exact
signed format, file modes, key rotation, and failure behaviour.

## Token-file contract

An ordinary absolute path is accepted. A relative path resolves beside the
JSON file. Before daemon startup and again before every poll, Fleet opens the
final path without following a symlink and requires:

- a regular file;
- exact mode `0400` or `0600`;
- at most 65,536 bytes;
- non-empty UTF-8 text with only trailing CR/LF removed;
- no embedded control character.

The token is excluded from link/material representations. A changed token
fingerprint rebuilds that peer's transport before its next request. If a peer
reflects the active bearer in an error, Fleet replaces the reflected forms
with `<redacted>` and drops the unsafe exception cause before status sees it.
Missing, unreadable, malformed, or newly unsafe files fail only that peer's
attempt and enter its normal backoff; no other peer receives or reuses the
credential.

For a direct owner-only file, atomically replace it to rotate without a daemon
restart. Keep the same safe mode on the replacement.

## systemd credentials

The supplied unit uses:

```ini
LoadCredential=peer:/etc/synapse-fleet/credentials/%i
ExecStart=/opt/synapse-fleet/.venv/bin/synapse-fleet sync run \
  --config /etc/synapse-fleet/%i.json
```

Loading a directory prefixes each runtime credential with `peer_`. If the
source is `hubB.token`, configure:

```json
"token_file": "credential:peer_hubB.token"
```

The same directory carries the named-licensee licence. If the source is
`fleet.licence.json`, configure:

```json
"licence_file": "credential:peer_fleet.licence.json"
```

`credential:NAME` resolves only inside systemd's
`$CREDENTIALS_DIRECTORY` (or the explicit `--credentials-dir` used by
`config validate`). It cannot contain a slash or escape that directory. The
unit argv contains only the non-secret config path; it has no token-bearing
environment file or expanded token argument.

systemd snapshots `LoadCredential=` data when the unit starts. Replace the
owner-only source and restart the service to activate a systemd-managed token.
Use a direct owner-only path when live, no-restart credential rotation is the
deployment requirement.

## Legacy compatibility boundary

The old `sync run --state-dir ... --local-id ... --peer ...` flags remain for
one compatibility window and pass through one converter. It emits a
deprecation warning and requires explicit `--licence-file` plus
`--licence-trust-store`; licence enforcement cannot be bypassed through the
legacy path. Global `--interval`, `--limit`, trust flags, scheduler flags, and
especially inline `--token` cannot be mixed with `--config`.

An inline legacy token is process-visible by definition. Do not use that path
for a service. The systemd unit and all new examples use only versioned config
plus credential files.
