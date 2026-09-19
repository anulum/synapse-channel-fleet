<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Maintenance preview and recovery

`synapse-fleet maintenance preview` reads the current and proposed Fleet
configurations, signed licences, credential sources, pinned certificates,
retained health, a separate rollback copy, a service dependency and live
authenticated peer state using both current and proposed credentials. It makes
no service, trust, file or network changes beyond bounded read probes. Exit 0
means every check is `ok`; exit 1 means a
diagnostic blocked the preview; exit 2 means invalid input. An `unknown` or
`warning` also blocks readiness. The JSON result names each independent reason,
including licence expiry, certificate expiry, authentication failure, clock
skew, replication lag, inactive capped test and disconnected tunnel.

Capture a complete, access-controlled state-directory backup with the daemon
quiesced according to the deployment's backup procedure. Resume the healthy
daemon, then compare that separate copy before the planned change. The preview
checks the mirrored peer events, cursors and status against the live retained
state and records a SHA-256 digest of that evidence. It does not verify every
auxiliary file or make a backup itself. Preserve the complete backup and its
access controls for rollback. Never use the active state directory as the
rollback path. If the daemon advances a cursor or rewrites status after the
copy, refresh the rollback copy from a consistent snapshot and repeat the
preview. A stale mirror is blocked even when it would still be partly usable.

```bash
synapse-fleet maintenance preview \
  --config current.json --replacement-config proposed.json \
  --rollback-state-dir /secure/rollback/fleet-state \
  --service-unit synapse-fleet-sync@hubA.service \
  --tunnel-unit synapse-fleet-tunnel@hubA.service \
  --json > /secure/rollback/preview.json
```

For an explicitly supervised local process, use `--service-pid` and optionally
`--tunnel-pid` instead of the unit names. Use `--unit-scope user` for user
systemd units. `--capped-until` records the end of a bounded test; an inactive
test remains blocked. Protect the saved preview as operator evidence. A
preview is advisory: an operator separately authorises and executes any
upgrade, rollback, restart, renewal or remote change. Re-run it if config,
trust, licence, rollback copy or peer health changes before execution.

After the operator's change, require fresh authenticated reads, green retained
health, active dependencies, unchanged rollback evidence and each peer cursor
strictly past its saved baseline:

```bash
synapse-fleet maintenance verify \
  --config active.json --baseline /secure/rollback/preview.json \
  --rollback-state-dir /secure/rollback/fleet-state \
  --service-unit synapse-fleet-sync@hubA.service \
  --tunnel-unit synapse-fleet-tunnel@hubA.service --json
```

`verify` accepts only a ready preview generated within four hours with the
same local identity and peer set. Exit 0 requires all recovery checks; exit 1
means recovery is unproven; exit 2 means malformed or stale baseline input.
Emit or wait for a new permitted peer event if a healthy idle system has no
cursor progress. Do not manufacture an event solely to clear this gate in
production. A failed verify calls for operator investigation and, if needed,
the separately authorised rollback procedure; the CLI never rolls back.
