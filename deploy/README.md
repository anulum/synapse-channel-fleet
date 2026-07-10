<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Deployment — SYNAPSE fleet sync daemon (headless)

Runs on any hub host (validated for the headless ML350 story: CLI +
systemd, no display). Install from the private index; the daemon is
read-only against peers and needs only outbound WebSocket.

```bash
# 1. system user + install (once)
adduser --system --group --home /opt/synapse-fleet synapse-fleet
python3 -m venv /opt/synapse-fleet/.venv
# private index per the D6 install story (scoped credential from the vault)
/opt/synapse-fleet/.venv/bin/pip install \
  --index-url https://LICENSEE:TOKEN@remanentia.com/wheels/simple/ \
  synapse-channel-fleet

# 2. per-identity environment file (once)
install -d -m 0750 /etc/synapse-fleet
cat > /etc/synapse-fleet/hubA.env <<'ENV'
FLEET_PEERS=--peer hubB=wss://hub-b.example:8876 --peer hubC=wss://hub-c.example:8876
FLEET_TOKEN=--token REPLACE_WITH_PEER_TOKEN
FLEET_SCHEDULING=--max-concurrency 4 --max-pages 16 --max-events 5000 --max-peer-seconds 10
ENV
chmod 0640 /etc/synapse-fleet/hubA.env

# 3. systemd template instance (once)
cp /opt/synapse-fleet/.venv/.../deploy/synapse-fleet-sync@.service \
  /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now synapse-fleet-sync@hubA

# 4. verify
/opt/synapse-fleet/.venv/bin/synapse-fleet sync status \
  --state-dir /var/lib/synapse-fleet/hubA --json
```

State (mirror + cursors + status) lives under
`/var/lib/synapse-fleet/<identity>/`, managed by systemd `StateDirectory`.
A daemon-lifetime kernel lock refuses a second writer for the same directory.
On restart, the daemon strictly decodes every retained event and resumes only
when each cursor equals its journal tail.

## Fair scheduling and drain budgets

Each peer receives its own next-attempt timestamp. Success schedules that peer
at its `poll_interval`; failure schedules only that peer through exponential
backoff. Due peers run concurrently under one global ceiling, while a
single-flight lock preserves page ordering for each peer.

The service example sets the production defaults explicitly:

- `--max-concurrency 4` — simultaneous due peers;
- `--max-pages 16` — completed pages per peer and cycle;
- `--max-events 5000` — new durable events per peer and cycle;
- `--max-peer-seconds 10` — elapsed time per peer and cycle, including a
  blocked transport fetch.

A short page sets `caught_up=true`. Reaching a page, event, or wall-time budget
sets `caught_up=false` with `budget_exhausted_reason`; it is a resumable partial
success, clears the failure streak, and schedules the peer at its normal
interval. A transport or protocol failure instead increments only that peer's
backoff. Inspect the additive fields with `sync status --json`. The legacy CLI
applies one `--interval` to all listed peers; versioned per-peer configuration
lands separately. See [the scheduling contract](../docs/sync-scheduling.md).

## Journal integrity and recovery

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

## Deny-by-default federation gate (mutual-TLS peers)

For cross-organisation or WAN peers, gate every poll: install the `[mtls]`
extra and pass `--federation-store` (the operator-confirmed peered-domain
policy) plus `--trust-config` to `sync run`. The trust config pins each
peer's certificate and the domain/namespace/signing-key it is followed
under:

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

Without these flags the daemon runs ungated — appropriate only for a
single hub or a trusted LAN.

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
