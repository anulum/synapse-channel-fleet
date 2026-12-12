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

Authentication findings use the diagnostic report's typed `failure_kind`,
retained across credential redaction. HTTP 401/403 and Core authentication close
frames are distinguished from transport failures; the same 4010 code used for
connection supersession does not imply rejected credentials. Error strings and
arbitrary peer text do not determine the category or enter the report.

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
`--tunnel-pid` instead of the unit names. PID probes require an exact positive
integer. Linux uses a signal-zero existence check; Windows opens the PID with
synchronization rights and reads its completion state without sending a signal
or requesting termination rights. A joined process is inactive. An access denial
or unavailable observation produces `unknown` and blocks readiness. PID reuse
can race any snapshot: the check does not establish executable identity or
ownership. Operators must verify those independently before changing a process.
A readable system process can therefore be reported as active even though the
operator does not own it; a denied Linux signal-zero probe remains unknown.
For systemd dependencies, an active target without `MainPID` is also unknown:
target activation does not establish that a service process is running.
Diagnostics leave a missing state directory absent. An existing owner-private
directory with no retained peer mirror is reported with cursor zero, even when
it already contains status files or empty journal/cursor directories. Diagnosis
leaves its files and directory layout unchanged. Retained peer data in an
incomplete layout still fails integrity checks. Cursor and integrity are read
from one held state root across the configured peers, with one bounded peer
inventory scan for the whole pass. Malformed retained peer names produce the
same integrity warning and preserve the stored evidence.
The bounded `local mirror corrupt` warning omits
untrusted filesystem detail; preserve the state before explicit recovery.
A pending prune
intent is reported as invalid retained evidence and preserved for explicit
writer recovery; diagnostic reads never finish or remove it.

Use one exact systemd name for each of `--service-unit` and `--tunnel-unit`.
For example, name `synapse-fleet-sync@hubA.service` to check that instance.
Empty names, patterns such as `synapse-fleet-sync@*.service`, templates
without an instance, paths and bare numbers produce a blocked
`invalid_process_reference` finding.
Use the PID options for process IDs. An omitted service remains unknown
and blocks readiness.
Use `--unit-scope user` for user systemd units. `--capped-until` records the end of a bounded test; an inactive
test remains blocked. Protect the saved preview as operator evidence. A
preview is advisory: an operator separately authorises and executes any
upgrade, rollback, restart, renewal or remote change. Re-run it if config,
trust, licence, rollback copy or peer health changes before execution.

After the operator's change, require fresh authenticated reads, green retained
health, active dependencies, unchanged rollback evidence, and for each peer
either cursor advancement past its saved baseline (`cursor_advanced`) or, when
the peer is genuinely idle with zero new events, a fresh post-baseline
authenticated sync cycle (`last_success_at > baseline.generated_at`,
`consecutive_failures == 0`, `caught_up == true`, matching cursor) confirmed
by a healthy live probe with zero pending remote events
(`cursor_caught_up_idle`):

```bash
synapse-fleet maintenance verify \
  --config active.json --baseline /secure/rollback/preview.json \
  --rollback-state-dir /secure/rollback/fleet-state \
  --service-unit synapse-fleet-sync@hubA.service \
  --tunnel-unit synapse-fleet-tunnel@hubA.service --json
```

`verify` accepts only a ready preview generated within four hours with the
same local identity and peer set. The live probe must be newer than the saved
preview and at most 120 seconds old, even if the cursor has advanced. A probe
at or before the preview timestamp produces `live_probe_not_after_baseline`.
Run `verify` again to collect a new probe.
Exit 0 requires all recovery checks; exit 1
means recovery is unproven; exit 2 means malformed or stale baseline input.
On a healthy idle hub, let the restarted daemon complete one authenticated sync
cycle after the baseline timestamp instead of manufacturing synthetic events in
production. A failed verify calls for operator investigation and, if needed,
the separately authorised rollback procedure; the CLI never rolls back.

The public preview and recovery APIs reject nonfinite or boolean clocks,
conflicting PID and unit references, and unsupported unit scopes before
reading the configuration or the saved preview. The CLI rejects conflicting
dependency arguments and unsupported scopes during argument parsing.
A malformed current or replacement
configuration remains a blocked finding; its original bytes are preserved.

Live maintenance regression tests use a pinned mTLS peer and actual sync cursors.
They require readiness to be denied for pending events or a corrupt local cursor,
and restored only after a real drain or exact restoration of the owned cursor.
A stale, wrong-scope, duplicate or incomplete diagnosis cannot prove readiness.
Revoked or expired federation policy also blocks readiness, even when the local
mirror is healthy and caught up. Preview preserves the policy bytes and reports
`peering_not_active` separately. Readiness must be rechecked after an authorised
policy restoration; restoring a policy file alone does not prove a live peer.
Clock-skew and certificate-horizon tests use the supported observation-clock
arguments; they never change the host clock or a standing service.

On Windows, rollback custody includes the effective user SID, restrictive DACL
and case-sensitive directory namespace for every nested object. A generic file
copy can assign an elevated token's default owner, so equal file contents alone
do not prove an admissible rollback tree. The regression fixture creates each
copied directory and file through the journal's protected creation API and
preserves sealed-file attributes before verifying the snapshot.
