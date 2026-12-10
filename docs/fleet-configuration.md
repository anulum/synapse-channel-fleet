<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — hub and peer configuration
-->

# Versioned Fleet configuration and peer credentials

This page describes the versioned JSON configuration of a Fleet daemon, and how
its peer credentials are supplied without a secret in that document.

Use one versioned JSON document for a long-running daemon:

```bash
synapse-fleet config validate /etc/synapse-fleet/hubA.json
synapse-fleet sync run --config /etc/synapse-fleet/hubA.json
```

The complete deployable example is
`deploy/fleet.example.json`. JSON is
non-secret: a bearer value is never valid in this document.

## Hub host prerequisites

Fleet follows a Core hub; its own mirror directory and the hub database have
separate storage contracts. A Core hub bound outside loopback requires a
SQLCipher-backed database and `--db-key-file`. Install Core's `sqlcipher`
extra using the approved, hash-locked package inputs for that host, then create
an owner-only key before creating a new database:

```bash
install -d -m 700 /var/lib/synapse-hub
synapse encrypt-key generate /var/lib/synapse-hub/db.key
synapse hub --host HUB_ADDRESS --port 8890 \
  --db /var/lib/synapse-hub/hub.db \
  --db-key-file /var/lib/synapse-hub/db.key
```

Replace `HUB_ADDRESS` with the local listening address. The command illustrates
storage arguments. Add the deployment's TLS, token,
identity and federation serving-policy arguments before exposing the listener.
Retain the database key with the protected backup. For an existing plaintext
journal, stop its hub and use Core's explicit migration procedure with a
backup; supplying a key to the old file does not convert it. Forwarded journals
also need the explicit receiving-ownership binding required since Core 0.99.37
before adoption.

Confirm that each host admits the other host's actual hub TCP port; standing
SSH reachability alone does not prove this. Restrict firewall rules to the
intended peers and preserve TLS and identity verification. A temporary test
rule needs independent automatic cleanup and exact before/after verification.
See [cross-hub validation](cross-hub-validation.md) for the physical test scope
and observed delivery semantics.

## Version 3 schema

The current version is 3. A version-2 document still loads unchanged, with
spend disabled; version 3 adds only the optional `spend` section, and `spend`
in a version-2 document is refused. The root object has exactly these fields:

| Field | Contract |
| --- | --- |
| `version` | Integer `3`, or `2` for a document without `spend`; booleans and unknown versions fail. |
| `local_id` | Non-empty identity presented to every peer. |
| `state_dir` | Durable mirror/status directory; relative paths resolve beside the JSON file. |
| `licence_file` | Owner-only offline signed licence; a path or `credential:NAME`. |
| `licence_trust_store` | Operator-controlled Ed25519 public-key trust store. |
| `scheduler` | Exact bounded-work object described below. |
| `journal` | Optional exact rotation limits; bounded defaults apply when omitted. |
| `identity` | Optional follower identity key, described below. |
| `local_hub` | Optional local Core endpoint for committing fetched attachments, described below. |
| `pool_links` | Optional operator links from advertised pool aliases to spend pool ids, described below. |
| `spend` | Optional revocation store and pinned operator keys for shared-pool reservations, described below; version 3 only. |
| `peers` | Non-empty ordered list with unique peer IDs. |

`scheduler` requires positive `max_concurrency`, `max_pages`, `max_events`,
and finite positive `max_peer_seconds`. No string or boolean coercion occurs.

`journal`, when present, requires positive integer `segment_max_bytes` and
`segment_max_events`. Fleet seals the active peer journal when either limit is
reached. The byte threshold cannot exceed 64 MiB. Omitting the object uses
16 MiB and 50,000 events. One encoded append is capped at 8 MiB, so the
recoverable active suffix is hard-bounded at 72 MiB if interruption occurs
after journal fsync but before sealing. A suffix at that ceiling must be sealed
before another append. Rotation never deletes evidence;
checkpoint creation and prune are explicit maintenance commands documented in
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
- `client_certificate_file` and `client_key_file`: a paired owner-only mTLS
  identity presented to the peer, described below;
- `trust`: an exact object containing `config` and `federation_store` paths;
- `health`: an exact object enabling the doctor's forward-backlog probe,
  described below. Its only field, `token_file`, is optional.

Trust references are per peer. Multiple peers may point to the same trust pair;
the runtime shares one live loader only when their optional client-identity
paths also match, while still applying the correct peer ID. Every pinned peer
surface — sync polling, claim forwarding, spend operations, attachment fetches,
forward-backlog probes, pinned TLS probes, configured fleet health, and
maintenance material checks — enforces the federation store's live revocation,
expiry (`expires_at`), and namespace grants fail-closed. A peer without `trust`
is deliberately ungated, which is appropriate only on an open local/trusted
network.

Client identity fields must appear together and require `trust`: Fleet never
presents a client private key over an unpinned transport.

## Follower identity key

The optional root `identity` object has exactly two fields:

| Field | Contract |
| --- | --- |
| `key_file` | Owner-only Ed25519 PKCS#8 PEM private key; a path or `credential:NAME`. |
| `key_id` | Non-empty key id the peer hubs' identity trust bundles know it by. |

With it, Fleet signs the first frame of every peer pull as `local_id`, like a
seat's registration:

- A hub that requires identity binding admits the follower without a client
  certificate, for example behind a TLS-terminating proxy.
- To be served, and not only admitted, the hub's
  `--multihub-serving-policy` grant for `local_id` must name this key as
  `identity_key_id` (Core 0.99.34).
- Without such a grant, the hub admits the follower and answers every pull
  with an empty snapshot.

Enrol the public half on each hub for `local_id`, for example with
`synapse identity machine-key --sender LOCAL_ID --trust FILE` on the hub
side. Fleet reads the key once at start-up, through Core's owner-only secret
reader. A missing, shared-mode or non-Ed25519 key fails `config validate`
and daemon start. The diagnostic names the file, never key material.
`sync run`, `doctor --config` and `maintenance` all sign with it.

`synapse-fleet doctor --config` probes each peer through that peer's own
`trust` pair and client identity, as `sync run` and `maintenance` do. The
global `--trust-config`/`--federation-store` pair covers diagnosed peers without
their own `trust` and supplies the peering-state check. Their paths accept
the same direct or `credential:NAME` forms as `token_file`.
The diagnosed daemon status must also be current (300 seconds by default,
set with `--max-status-age`). Missing, stale, future-dated, or wrong-identity
status fails health even when all configured peer probes succeed; see
[deployment diagnosis](public-api.md#deployment-diagnosis).

## Local hub for attachment imports

The optional root `local_hub` object tells `synapse-fleet attachment fetch
--import` where to commit a fetched object (see
[attachment transfer](attachment-transfer.md)):

| Field | Contract |
| --- | --- |
| `uri` | This hub's `wss://` URI, or `ws://` only for `localhost` or a loopback address; without userinfo, query or fragment. The import sends the hub token and the attachment bytes over this connection, so a plaintext `ws://` hub elsewhere is refused before any credential is read. A `wss://` hub must present a certificate the system trust store accepts. |
| `agent` | Name part of the importing identity, `[A-Za-z0-9][A-Za-z0-9._-]*`, at most 64 characters. |
| `message_auth_key_file` | Owner-only file with one `KEY_ID:SECRET` line; a path or `credential:NAME`. Required: Core accepts attachment writes only with a per-message key. |
| `token_file` | Optional owner-only bearer token file; a path or `credential:NAME`. |
| `identity` | Optional `{key_file, key_id}` for a hub that requires identity binding. |

An object of project `P` is committed by `P/<agent>`, because Core lets only a
member of a project write to that project's attachment store. On the local hub,
enrol each such identity for the token and the per-message key, grant it the
`P/attachment-write` role and an ACL rule allowing `attachment-write` on project
`P`. The credential files are read, and the identity key is checked, before the
transfer starts; a missing, shared-mode or malformed file exits 2 and names the
file, never its content.

## Pool links

The optional root `pool_links` list tells `synapse-fleet pools --live` which
spend pool an advertised alias stands for. Each entry has exactly three fields:

| Field | Contract |
| --- | --- |
| `peer` | A configured peer id: the hub that owns the pool and advertises the alias. |
| `alias` | The advertised alias, `[A-Za-z0-9._-]`, 1 to 64 characters (Core's advert rule). |
| `pool` | The spend pool id on that owner, `[A-Za-z0-9._:/@-]`, 1 to 128 characters (Core's rule). |

A (peer, alias) pair may appear once. The link is the operator's statement;
Fleet cannot verify it from the advert, which never carries a pool id, and it is
never sent to other hubs.

## Spend

The optional root `spend` object (version 3) enables `synapse-fleet spend
reserve`. It has exactly two fields:

| Field | Contract |
| --- | --- |
| `revocation_store` | The owner-only directory of owner revocations; a relative path resolves beside the JSON file. |
| `revocation_keys` | A non-empty object from key id (`[A-Za-z0-9._:/@-]`, 1 to 128 characters) to the exact strict base64 of a raw 32-byte Ed25519 public key. |

```json
"spend": {
  "revocation_store": "/var/lib/synapse-fleet/revocations",
  "revocation_keys": {"operator-1": "<base64 raw Ed25519 public key>"}
}
```

- **Pinned keys.** These are the operator keys allowed to sign an owner
  revocation. `synapse-fleet spend revocation add --config FLEET.json --file
  SIGNED.json` records a revocation only when one of them verifies it, and
  records the signer's pinned key with it. Every read verifies every record
  under the pinned keys again. A record naming a key that is not pinned, or a
  record with malformed keys, refuses the whole read, so a record never
  vouches for its own key. Removing a key from the configuration therefore
  refuses every record it signed until that record is removed or the key is
  pinned again.
- **Load-time checks.** A `spend` object without both fields, with no keys,
  with a key that is not strict base64 of exactly 32 bytes in its one
  canonical spelling, or with a malformed key id is refused when the
  configuration loads.
- **Spend disabled.** Without the section, `spend reserve` exits 2 before it
  sends anything, because it could not tell a fenced grant from a usable one.
  `spend settle` and `spend status` do not need it.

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
complete path without traversing symlinks or Windows junctions and requires:

- a regular file;
- ownership by the effective service user and exact mode `0400` or `0600`
  on POSIX, or the current Windows user's SID and an owner-only DACL on Windows;
- at most 65,536 bytes;
- non-empty UTF-8 text with only trailing CR/LF removed;
- no embedded control character.

Windows admission checks native ownership and access rights rather than the
POSIX mode returned by `stat`. SYSTEM and Administrators entries are permitted
by the Core credential policy; an ordinary-user or Everyone access grant is
refused. The same held file is bounded and its metadata rechecked across the
read. Token contents and operating-system exception text never enter file-read
refusals.

Names containing a NUL character are refused before opening the input on both
Linux and Windows. Fleet does not read a truncated filename or include the
rejected name in a file-read error. A malformed configured token path makes
`doctor --json` refuse the configuration before connecting, with exit code 2
and a fixed file-read error. Restoring the original protected path permits
the next probe to recover.

The token is excluded from link/material representations. A changed token
fingerprint rebuilds that peer's transport before its next request. If a peer
reflects the active bearer in an error, Fleet replaces the reflected forms
with `<redacted>` and drops the unsafe exception cause before status sees it.
Missing, unreadable, malformed, or newly unsafe files fail only that peer's
attempt and enter its normal backoff; no other peer receives or reuses the
credential.

For a direct owner-only file, atomically replace it to rotate without a daemon
restart. Keep the same owner protections on the replacement. A newly unsafe
replacement is refused on the next read; restoring a protected file permits
the next attempt to proceed.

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
`config validate` and config-backed runtime/readiness commands). It cannot
contain a slash or escape that directory. Both `sync run --credentials-dir`
and `doctor --credentials-dir` require `--config`; unconfigured operation
rejects the directory instead of silently ignoring its credential authority.
The unit argv contains only the non-secret config path; it has no token-bearing
environment file or expanded token argument.

systemd snapshots `LoadCredential=` data when the unit starts. Replace the
owner-only source and restart the service to activate a systemd-managed token.
Use a direct owner-only path when live, no-restart credential rotation is the
deployment requirement.

## Forward-backlog health probe

A SYNAPSE CHANNEL hub (Core 0.99.30 or later) started with `--metrics` reports,
on `GET /health`, the chats it forwarded to other hubs that are still waiting
for an answer: per destination hub, the `pending` count and
`oldest_pending_seconds`. A peer hub that stopped answering shows up here first.
Configure the probe on the peer whose backlog you want to see:

```json
"health": {"token_file": "credential:peer_hubB.metrics"}
```

`token_file` holds the hub's `--metrics-token`. It follows the token-file
contract below and is read again on every probe. Omit it (`"health": {}`) only
for a hub serving `/health` without a token. The probe runs only in
`synapse-fleet doctor --config`. It uses the peer's own URI host and port and
the same TLS material as the peer's WebSocket transport: the pinned certificate
from its `trust` pair and, when configured, its client identity. A `wss://` peer
without `trust` is verified against the system trust store. The probe ignores
proxy environment variables, follows no redirects, and reads at most 1 MiB.

The doctor prints `forward backlog: HUB=N (oldest Ss)` per destination hub, or
`none`, and adds `forward_backlog` and `forward_backlog_state` to `--json`. It
warns when the oldest waiting forward is older than `--max-forward-backlog-age`
(default 300 seconds), or when the probe fails (`failed`: for example a wrong
token, or a hub without `--metrics`). It also warns when the peer's Core
predates the field (`not-reported`).

## Client mTLS identity contract

For a SYNAPSE CHANNEL peer whose serving policy requires mTLS, configure both
files on that peer:

```json
"client_certificate_file": "credential:peer_hubB-client.pem",
"client_key_file": "credential:peer_hubB-client.key"
```

Fleet opens each final path without following symlinks and requires a non-empty
regular file with exact mode `0400` or `0600`, bounded to 1 MiB. It captures the
certificate chain and key bytes together with the trust config, federation
store, and pinned server certificates. All bytes contribute to one immutable
generation digest. A changed certificate or key therefore rebuilds the TLS
context before the next peer request; an absent, partial, permissive, symlinked,
empty, malformed, or mismatched identity refuses that request without using the
previous cached generation.

The captured private key is excluded from representations and never written to
status or diagnostics. Python's TLS loader requires filenames, so Fleet stages
the already captured pair only inside a fresh mode-private temporary directory,
loads it into the in-memory `SSLContext`, and removes the staging files before
the connector is returned. The connector continues to verify the server against
the exact pinned certificate set and refuses plaintext `ws://`.

A configured server certificate may be self-signed or signed by a CA. Fleet
uses Python's [partial-chain verification](https://docs.python.org/3/library/ssl.html#ssl.VERIFY_X509_PARTIAL_CHAIN)
to treat the exact configured certificate as the trust anchor. A CA-signed
leaf therefore works without trusting its issuer's other certificates.
Hostname and expiry verification remain enabled, and an unlisted certificate
from the same CA is refused. Client mTLS credentials remain separate from the
server pin.

For direct paths, atomically replace both owner-only files before the next poll;
an intermediate mismatched generation fails closed and normal backoff retries
the next complete generation. With systemd `LoadCredential=`, restart the unit
after rotating its credential sources because systemd snapshots them at start.

## Content-minimized fleet health

For a proposed change, use the live [maintenance preview and recovery
checks](maintenance.md) as well as configured health. Health alone does not
prove that a replacement licence, certificate or rollback copy is usable.

Configured `doctor --json` peer entries expose `failure_kind` as
`authentication`, `transport`, or `null` after a successful probe. HTTP 401/403
represent authentication or access refusals; they do not identify which
credential or handshake restriction caused the refusal. Core authentication
close reasons are retained as typed metadata even after credential-bearing
exception chains are removed. Human-readable `error` remains a fixed safe
sentence, without peer exception text. Maintenance consumes the category
directly so a rejected token remains distinguishable from an unavailable peer.

Run `synapse-fleet health --state-dir STATE --json` against retained peer
journals. The command is offline and read-only. It aggregates Core's local
health counters plus Fleet's durable partition/heal transitions, and reports a
red state for expired claims, escalated dead letters, or unresolved partitions;
contention and ordinary dead letters are amber. The schema is deliberately
counts-only: peer ids, agent identities, tasks, namespaces, messages, paths,
notes, and event payloads are never emitted.

Retained rows are read through Core's public multi-hub view, the rows a hub
served raw before it adopted the view included (see
[the public view in the mirror](journal-recovery.md#the-public-view-in-the-mirror)).
View `public-v3` serves an immediate delivery receipt's `dead_lettered` flag, so
`dead_lettered_messages` counts mirrored dead letters where the flag is present.
A receipt served or stored under `public-v2` has no flag; it is counted as
`dead_letter_unmeasured_receipts`, never as a dead letter or as proof that none
happened, and it does not move the level. Escalated dead letters are still
counted, by their kind.

Use `synapse-fleet health --config FLEET.json --json` for deployment readiness.
This stricter offline mode resolves the same optional `--credentials-dir` as the
daemon, compares configured peers with retained journals and the last atomic
status snapshot, checks snapshot age and local-identity agreement, counts poll
failures, incomplete drains, and wire-negotiation warnings, and validates token,
trust, pinned-certificate, and paired client-identity inputs without connecting
to any peer. `--max-status-age SECONDS` defaults to 300 seconds.
Both `--credentials-dir` and `--max-status-age` are configured-readiness inputs
and require `--config`; state-directory mode rejects them instead of silently
producing a green semantic-only report.

Configured readiness is red when expected journals or status peers are absent,
unexpected peers are present, the status is absent, stale or dated after the
clock (the clock moved back since it was written, so it proves nothing about
now; `status_age_seconds` is then negative and `stale_status` true), the local identity
does not match, a peer reports failure, or an input cannot be validated. It is
amber for incomplete drains or missing/warning wire observations. Unpinned peers
are counted for operator visibility but do not independently change the level,
because open trusted-network peers remain an explicit supported configuration.
The configured report remains counts-only; it emits none of the configured peer
ids, identities, paths, URIs, credentials, errors, or retained content.

## Legacy compatibility boundary

The old `sync run --state-dir ... --local-id ... --peer ...` flags remain for
one compatibility window and pass through one converter. It emits a
deprecation warning and requires explicit `--licence-file` plus
`--licence-trust-store`; licence enforcement cannot be bypassed through the
legacy path. Repeated `--peer` entries must have unique peer IDs; duplicates
fail before the deprecation warning, licence or trust reads, durable-state
creation, and transport. Global `--interval`, `--limit`, trust flags and
scheduler flags cannot be mixed with `--config`.

There is no inline `--token` on `sync run` or `doctor`. A token on the command
line is visible in the process list, so it was removed before the first Fleet
release. The legacy flags reach only peers that need no token. An
authenticated peer needs the versioned config and its owner-only `token_file`
(or a systemd credential). The systemd unit and all examples use only that
path.
