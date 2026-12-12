<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Fair scheduling and bounded drains

The Fleet daemon schedules work per peer. One failed, slow, or backlogged peer
cannot dictate the cadence of every other link.

## Due-time policy

Every completed attempt writes `next_attempt_at`:

- success or budget-limited partial success: completion time plus that peer's
  `poll_interval`;
- transport, journal, or protocol failure: completion time plus that peer's
  exponential backoff delay.

Actual due decisions use a monotonic clock, so an NTP or manual wall-clock jump
cannot make a peer run early or stall its duration. `next_attempt_at` remains a
derived UNIX timestamp for operator readability.

The scheduler selects only due peers. A shared semaphore enforces
`max_concurrency`, and a per-peer async lock prevents overlapping drains when
two callers request a cycle concurrently. Cancellation waits for every worker
created by that scheduler invocation to finish or acknowledge cancellation.

## Drain limits

One due peer can consume at most:

- `max_pages` completed pages;
- `max_events` newly journalled events; and
- `max_peer_seconds` elapsed seconds, including a blocked fetch.

The event budget may cut a fetched page. The daemon journals only the accepted
prefix and exposes only that durable prefix to the in-memory follower. The
follower cursor therefore never leads the journal cursor. The next due cycle
resumes from the same verified tail without duplicate or out-of-order writes.

A short page is the only caught-up proof. Every fetched page is validated whole
for strict event structure and strictly increasing positive sequences before any
journal write or follower delivery. A peer that returns events at or below the
requested cursor, sends more events than the configured page limit, or repeats a
full page without cursor progress fails the attempt with a protocol error. The
follower never consumes unvalidated wire events at or below the durable cursor:
if the follower lags behind the local journal, overlapping wire events must
match the locally verified journal in canonical JSON and the follower receives
only verified durable events.

## Partial success in status

Budget exhaustion after at least one completed page is not a transport failure.
It resets the failure streak, uses the normal peer interval, and writes:

```json
{
  "caught_up": false,
  "budget_exhausted_reason": "pages",
  "last_cycle_pages": 16,
  "last_cycle_events": 5000,
  "last_cycle_elapsed_seconds": 3.2
}
```

The reason is one of `pages`, `events`, or `wall_time`.

When a short page proves the mirror current, `caught_up` is true and
`budget_exhausted_reason` is null. An empty page is a short page, so a peer
with nothing new still counts as a successful poll. Transport and protocol
failures set `caught_up` false, record `last_error`, and apply backoff. The new
keys are additive; `sync status` continues to render legacy snapshots that lack
them.

## No response before the deadline

A drain whose `max_peer_seconds` budget expires before the first page completes
is a failure, not a partial success: the peer accepted the connection but never
answered. The daemon keeps `last_success_at` and the durable cursor unchanged,
increments `consecutive_failures`, applies the exponential backoff delay, and
writes:

```json
{
  "last_success_at": 1788549000.0,
  "consecutive_failures": 1,
  "last_error": "no peer response within 10s (wall_time)",
  "caught_up": false,
  "budget_exhausted_reason": "wall_time",
  "last_cycle_pages": 0,
  "last_cycle_events": 0,
  "last_cycle_elapsed_seconds": 10.0
}
```

`last_success_at` therefore always names a poll in which the peer actually
answered; monitors must not read a fresh value into a silent peer.

## CLI configuration

```bash
synapse-fleet sync run \
  --state-dir /var/lib/synapse-fleet/hubA \
  --local-id hubA \
  --peer hubB=wss://hub-b.example:8876 \
  --max-concurrency 4 \
  --max-pages 16 \
  --max-events 5000 \
  --max-peer-seconds 10
```

All limits must be positive; elapsed values must also be finite. Start with the
defaults and tune from status evidence. Increasing concurrency raises open
connections and file-system pressure. Increasing budgets improves backlog
throughput but lengthens one cycle's worst-case completion time.

`sync run --once` replays the journal, runs one cycle, writes the status
snapshot and exits `0`. A peer that could not be reached still counts as a
completed cycle: the failure is recorded in that peer's status
(`consecutive_failures`, `last_error`), where a partition drill expects it. The
exit code is `2` only for configuration, licence, trust, credential or journal
errors. Read peer health from `sync status --json` or `health`, not from the
exit code.

Version-1 Fleet JSON supplies `interval` and `limit` per peer; see
[Versioned Fleet configuration](fleet-configuration.md). The legacy CLI still
applies one `--interval` and page `--limit` to every listed peer, but it now
passes through one deprecation-warning compatibility converter and cannot be
mixed with `--config`.

## Orderly stop

On POSIX, SIGINT and SIGTERM request an orderly stop. In a Windows console,
Ctrl+C and Ctrl+Break request the same drain boundary. The daemon finishes its
current bounded cycle, writes the resulting snapshot and releases its writer
lease. A stop received during idle polling or failure backoff wakes that wait.
Peer connectivity failures remain visible in status even when the daemon exits
normally with code `0`.

The CLI runner restores the previous process signal handlers on exit,
including after cancellation or a failed start. Run `run_daemon` in the
main thread. A second overlapping call raises `ValueError` before it can
replace the first runner's handlers. Applications that host several writers
in one process can use `SyncDaemon.run` with their own stop predicates.

An operator or dashboard must wait for the process to exit before starting a
replacement writer. A stop request alone does not prove that the writer has
released its state directory. Forced process termination follows a separate
recovery path: the replacement must reacquire the lease and verify/replay the
durable journal before synchronising again.

## Diagnostic failure output

`doctor --json` reports an unavailable peer with `error: "Peer probe failed."`
and a `peer unreachable` warning. The doctor presents the daemon's own
identity, and a Core hub admits one live connection per name, so a probe that
meets one of the daemon's pulls is closed with code 4009 and the reason
`name conflict`. The doctor repeats only that refusal, after 0.1 s, 0.2 s and
0.4 s. When every attempt is refused that way, the warning is
`local identity held by another connection` instead of `peer unreachable`: the
hub answered, and another connection holds the identity. A daemon pull that
meets a doctor probe is refused once and retried on its next poll, as for any
other failed pull. TLS failures retain the `tls probe failed`
finding and its `system-CA` label when the default trust store is used.
Unavailable forward-backlog probes report `forward backlog unavailable`;
corrupt mirrors report `local mirror corrupt`. These findings do not include
caught exception names, operating-system messages or reflected peer text.
The JSON report remains suitable for dashboard consumption, while the command
returns exit code 1 whenever the deployment is unhealthy.
