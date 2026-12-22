<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Deployment — SYNAPSE fleet sync daemon (headless)

Runs on any hub host (validated on a headless server: CLI +
systemd, no display). Install from the private index; the daemon is
read-only against peers and needs only outbound WebSocket.

```bash
# 1. system user + install (once)
adduser --system --group --home /opt/synapse-fleet synapse-fleet
python3 -m venv /opt/synapse-fleet/.venv
# Install from the private index using a scoped credential from the vault.
/opt/synapse-fleet/.venv/bin/pip install \
  --index-url https://LICENSEE:TOKEN@remanentia.com/wheels/simple/ \
  synapse-channel-fleet

# 2. non-secret config + owner-only source credentials (once)
install -d -m 0750 /etc/synapse-fleet
install -d -m 0700 /etc/synapse-fleet/credentials/hubA
install -m 0640 \
  /opt/synapse-fleet/.venv/share/synapse-fleet/fleet.example.json \
  /etc/synapse-fleet/hubA.json
install -m 0644 /secure-delivery/licence-trust.json \
  /etc/synapse-fleet/licence-trust.json
install -m 0600 /secure-delivery/fleet.licence.json \
  /etc/synapse-fleet/credentials/hubA/fleet.licence.json
install -m 0600 /dev/null /etc/synapse-fleet/credentials/hubA/hubB.token
install -m 0600 /dev/null /etc/synapse-fleet/credentials/hubA/hubC.token
# Write each peer's distinct bearer into its matching file through your
# credential manager. Never place a bearer in the JSON, environment, or argv.

# Optional pre-start validation. LoadCredential prefixes directory entries
# with `peer_`, so stage the same protected runtime names for the validator.
check_dir=$(mktemp -d)
chmod 0700 "$check_dir"
install -m 0400 /etc/synapse-fleet/credentials/hubA/hubB.token \
  "$check_dir/peer_hubB.token"
install -m 0400 /etc/synapse-fleet/credentials/hubA/hubC.token \
  "$check_dir/peer_hubC.token"
install -m 0400 /etc/synapse-fleet/credentials/hubA/fleet.licence.json \
  "$check_dir/peer_fleet.licence.json"
/opt/synapse-fleet/.venv/bin/synapse-fleet config validate \
  /etc/synapse-fleet/hubA.json --credentials-dir "$check_dir"
rm -rf "$check_dir"

# 3. systemd template instance (once)
install -m 0644 \
  /opt/synapse-fleet/.venv/share/synapse-fleet/synapse-fleet-sync@.service \
  /etc/systemd/system/synapse-fleet-sync@.service
systemctl daemon-reload
systemctl enable --now synapse-fleet-sync@hubA

# 4. verify
/opt/synapse-fleet/.venv/bin/synapse-fleet sync status \
  --state-dir /var/lib/synapse-fleet/hubA --json
```

State (segmented mirror + checkpoint + cursors + status) lives under
`/var/lib/synapse-fleet/<identity>/`, managed by systemd `StateDirectory`.
A `0700` state-directory mode plus service umask `0077` keep directory names,
status, active journal data, and atomic temporary files private to the Fleet
service identity. Fleet also tightens every state subdirectory and output file
it creates, so direct CLI operation retains the same owner-only boundary.
A daemon-lifetime kernel lock refuses a second writer for the same directory.
On restart, the daemon verifies the checkpoint and checksum-chained segments,
decodes only the suffix after each checkpoint cursor, and resumes only when
each cursor equals its segmented journal tail. Both shipped systemd units use
`Type=notify` with `WatchdogSec=60s`, restart-loop protection
(`StartLimitIntervalSec=300`, `StartLimitBurst=5`), and memory bounds taken
from the host (`MemoryHigh=20%`, `MemoryMax=25%` of the installed memory; set
your own in a drop-in where several daemons share a small host), while allowing
`AF_UNIX` alongside `AF_INET`/`AF_INET6` for `NOTIFY_SOCKET` delivery. The
daemon emits `READY=1` after journal replay and writer-lease acquisition,
`WATCHDOG=1` on each completed cycle and idle watchdog tick, and `STOPPING=1`
on orderly shutdown.

The unit loads `/etc/synapse-fleet/credentials/<identity>/` through systemd
`LoadCredential=`. Its read-only, service-private copies appear under
`$CREDENTIALS_DIRECTORY` as `peer_<source filename>`; the JSON resolves them
with `credential:peer_<source filename>`. The source files and runtime copies
never enter `ExecStart`, an environment value, status, or diagnostics. Replace
a direct owner-only `token_file` atomically for live reload. A systemd-managed
credential is snapshotted at unit start, so replace its source and restart the
unit to activate that rotation.

The same credential directory carries `fleet.licence.json`. Startup verifies
its Ed25519 signature, validity interval, key revocation, product, and the local
hub plus configured peer count before reading bearer files or opening sockets.
Renewal or scope changes require an atomic source replacement and service
restart. The verification is local and sends no licence or usage data. See
[Offline Fleet licence verification](../docs/licence-verification.md).

## Replacing a historical user-manager unit

The supported replacement for an earlier user unit is
`synapse-fleet-user-sync@.service`. Replacement is mandatory: deleting the
historical file without installing the audited unit does not close the host
remediation. Keep the replacement disabled while staging and validating it;
activation is a separate operator decision.

Install the production package under `/opt/synapse-fleet` as above. Choose a
filesystem-safe instance such as `governed`, then place its non-secret config
at `~/.config/synapse-fleet/governed.json` and owner-only credential sources
under `~/.config/synapse-fleet/credentials/governed/`. The instance selects
those paths only. Put the exact governed identity, for example
`SYNAPSE-CHANNEL-FLEET/fleet-follower`, in the JSON `local_id`; never encode a
slash-qualified identity in `%i`.

The JSON `state_dir` must name the matching user state directory, normally
`~/.local/state/synapse-fleet/governed`. Credential references retain the
`credential:peer_<source filename>` form used by the system deployment.

```bash
install -d -m 0700 ~/.config/systemd/user
install -m 0644 \
  /opt/synapse-fleet/.venv/share/synapse-fleet/synapse-fleet-user-sync@.service \
  ~/.config/systemd/user/synapse-fleet-sync@.service
systemctl --user daemon-reload
systemd-analyze --user verify synapse-fleet-sync@governed.service
systemctl --user is-enabled synapse-fleet-sync@governed.service
```

The final command must report `disabled` until the operator separately
authorises activation. The replacement runs `config validate` before every
start, loads credential sources through `LoadCredential=`, and passes only the
non-secret config path to `ExecStart`.

## Forwarding an operator claim

Use the same versioned peer configuration for an explicit owner-authorised
claim. Put only the non-secret claim body in an owner-controlled runtime file:

```bash
/opt/synapse-fleet/.venv/bin/synapse-fleet forward claim \
  --config /etc/synapse-fleet/hubA.json \
  --peer hubB \
  --namespace PROJ \
  --claimant PROJ/operator-1 \
  --task-id RELEASE-2026-07-10 \
  --claim-file /run/synapse-fleet/release-claim.json \
  --json

/opt/synapse-fleet/.venv/bin/synapse-fleet forward status \
  --state-dir /var/lib/synapse-fleet/hubA \
  --json
```

The command re-reads the selected peer's credential before every transport
attempt and uses its optional pinned trust snapshot. It exits zero only for a
verified owner grant. Denial or exhausted transport exits one; invalid input,
protocol data, configuration/trust preparation, or status-write failure exits
two. See
[the claim-forwarding contract](../docs/claim-forwarding.md) for cache and
early-release invalidation semantics.

## Fair scheduling and drain budgets

Each peer receives its own next-attempt timestamp. Success schedules that peer
at its `poll_interval`; failure schedules only that peer through exponential
backoff. Due peers run concurrently under one global ceiling, while a
single-flight lock preserves page ordering for each peer.

The service JSON sets the production defaults explicitly:

- `max_concurrency: 4` — simultaneous due peers;
- `max_pages: 16` — completed pages per peer and cycle;
- `max_events: 5000` — new durable events per peer and cycle;
- `max_peer_seconds: 10` — elapsed time per peer and cycle, including a
  blocked transport fetch.

A short page sets `caught_up=true`. Reaching a page, event, or wall-time budget
sets `caught_up=false` with `budget_exhausted_reason`; it is a resumable partial
success, clears the failure streak, and schedules the peer at its normal
interval. A transport or protocol failure instead increments only that peer's
backoff. Inspect the additive fields with `sync status --json`. Each peer's
`interval` and `limit` come from its own versioned config entry. The old global
flags remain only as one deprecated compatibility path. See
[the scheduling contract](../docs/sync-scheduling.md).

## Wire compatibility status

Every successful peer poll records Core's negotiated local, advertised peer,
and effective wire versions. Inspect the additive status object and its source
timestamp with:

```bash
/opt/synapse-fleet/.venv/bin/synapse-fleet sync status \
  --state-dir /var/lib/synapse-fleet/hubA --json
/opt/synapse-fleet/.venv/bin/synapse-fleet doctor \
  --state-dir /var/lib/synapse-fleet/hubA \
  --local-id hubA --peer hubB=wss://hub-b.example:8876
```

Matching peers have no wire warning. An omitted legacy advertisement, older
peer, or newer peer carries Core's negotiate-down warning while remaining
independently reachable. A transport failure retains the last successful
observation; use its age before treating the version as current. See
[the wire compatibility contract](../docs/wire-compatibility.md).

## Journal integrity and recovery

Before an operator change, run the read-only [maintenance preview](../docs/maintenance.md)
against the active service and a separately retained rollback copy. After the
change, use its saved baseline for authenticated recovery verification. The
CLI neither stops the service nor authorises a remote operation.

Stop the daemon before maintenance; the verifier deliberately refuses its live
writer lock:

```bash
systemctl stop synapse-fleet-sync@hubA
/opt/synapse-fleet/.venv/bin/synapse-fleet journal verify \
  --state-dir /var/lib/synapse-fleet/hubA --json
```

Exit zero means all strict journals and cursors agree. An ahead cursor is the
only automatically repairable state:

```bash
/opt/synapse-fleet/.venv/bin/synapse-fleet journal repair-cursor \
  --state-dir /var/lib/synapse-fleet/hubA --peer hubB
```

The command moves the cursor backward to the verified tail and never edits the
journal. It refuses behind cursors and corrupt files. Preserve the entire state
directory before any recovery action, then follow
[the journal recovery runbook](../docs/journal-recovery.md).

Rotation bounds the active file but retains every immutable segment by
default. After preserving the state directory, create a verified checkpoint
and explicitly prune only its covered prefix:

```bash
/opt/synapse-fleet/.venv/bin/synapse-fleet journal checkpoint \
  --state-dir /var/lib/synapse-fleet/hubA --json
/opt/synapse-fleet/.venv/bin/synapse-fleet journal prune \
  --state-dir /var/lib/synapse-fleet/hubA \
  --before-checkpoint --json
```

The daemon never prunes automatically. See
[the journal retention runbook](../docs/journal-retention.md) for segment
telemetry, checkpoint proof, and interrupted-transaction recovery.

## Deny-by-default federation gate (mutual-TLS peers)

For cross-organisation or WAN peers, gate every poll: give that peer a `trust`
object containing `federation_store` (the
operator-confirmed peered-domain policy) plus `config`. The referenced trust
config pins each peer's certificate and the domain/namespace/signing-key it is
followed under:

```json
{
  "version": 1,
  "peers": {
    "hubB": {
      "domain_id": "hub-b.example",
      "namespace": "SYNAPSE-CHANNEL",
      "signing_key_ids": ["ed25519:hub-b-2026"],
      "certfiles": ["/etc/synapse-fleet/pins/hub-b.pem"]
    }
  }
}
```

Every poll hashes and validates the current config, federation store, and
configured certificates. A changed generation rebuilds the authoriser and
TLS context before network I/O. An unreadable or malformed update fails that
poll closed (cursor unadvanced, bounded error, backoff); the daemon never uses
the previous allow snapshot as a fallback. A peer absent from the trust config
is refused rather than followed openly.

Replace trust config and certificate files atomically; do not overwrite a
certificate path in place during rotation. Federation-store mutations must
likewise use an owner-only atomic replacement.

Without a peer's `trust` object that peer runs ungated — appropriate only for
a single hub or a trusted LAN. See
[Versioned Fleet configuration](../docs/fleet-configuration.md) for the exact
schema, diagnostics, credential rotation, and legacy boundary.

### Rotating a peer's certificate without downtime

Because a peering accepts a SET of pins, rotate with no sync interruption:

```bash
# 1. accept the incoming certificate and key in the federation store
synapse-fleet federation add-pin --federation-store F --domain hub-b --certfile new.pem
synapse-fleet federation add-key --federation-store F --domain hub-b --key-id new-key
# 2. add new.pem/new-key alongside the old entries in trust.json
# 3. deploy the new certificate/key on the peer hub
# 4. retire the old store material, then remove it from trust.json
synapse-fleet federation remove-pin --federation-store F --domain hub-b --certfile old.pem
synapse-fleet federation remove-key --federation-store F --domain hub-b --key-id old-key
```

Signing keys rotate the same way (`add-key`/`remove-key`). `revoke`
denies the peering at the next poll of every follower using the store;
`list` shows each peering's pin/key counts, expiry, and revocation.
