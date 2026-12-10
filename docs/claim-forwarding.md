<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Lease-correct claim forwarding

Fleet asks the configured owning hub to decide a claim. The owner remains the
only authority: Fleet never converts a transport failure, malformed response,
wrong-hub response, or expired grant into a successful lease.

## Operator command

The claim body is a JSON object. Fleet injects `task_id`; a body that already
contains a different value is rejected. Duplicate JSON fields, non-object
documents, non-finite/non-JSON values, more than 64 levels, more than 4,096
aggregate object fields and array items, and files larger than 1 MiB fail before
network or forwarding-status use. Decoder recursion is reported as invalid
claim input rather than escaping the CLI. The complete canonical request after
Fleet injects identifiers and `task_id` must also fit the 1 MiB Core frame
contract; a source file below 1 MiB is not accepted when wrapping pushes the
wire object over that limit.

```json
{
  "note": "deploy release 2026-07-10",
  "ttl": 900,
  "worktree": "/srv/app",
  "paths": ["deploy/release.json"]
}
```

```bash
synapse-fleet forward claim \
  --config /etc/synapse-fleet/hubA.json \
  --peer hubB \
  --namespace PROJ \
  --claimant PROJ/operator-1 \
  --task-id RELEASE-2026-07-10 \
  --claim-file /run/synapse-fleet/release-claim.json \
  --json
```

The selected peer supplies its URI, token-file reference, and optional pinned
trust references. The token file and live federation trust policy (including
federation-store revocations, `expires_at`, and granted namespaces) are checked
immediately before every transport attempt, so an atomic replacement or
revocation takes effect before the next retry without contacting the peer.
Bearers never belong in the claim file, versioned config, environment, or
command line.
Fleet checks the claim file's JSON nesting before decoding it. The bound
follows the forward request's JSON depth limit across Python versions.

Exit status is `0` for a verified grant, `1` for an authoritative denial or
exhausted transport attempts, and `2` for invalid input, invalid/mismatched
protocol data, unsafe configuration/trust preparation, or status persistence
failure.

Peer, namespace, claimant, and task identifiers must be non-empty. Retry
counts, finite positive backoff bounds, and the finite positive transport
timeout are validated before config or licence input. After strict config
parsing, the selected peer must exist before licence verification. A valid
selection then passes licence admission before Fleet reads the claim body,
credential, trust material, state, or transport.

## Exact deduplication and lease bounds

`ResilientClaimForwarder` fingerprints the complete canonical request:
namespace, claimant, task id, and every claim-body field. Reordering JSON object
keys keeps the fingerprint; changing any value produces a new request. Owner
results are deep-snapshotted so caller mutation cannot alter a cached grant.

Only two states deduplicate:

1. concurrent copies of one exact request share its in-flight transport task;
2. a verified grant may be reused until the earlier of its authoritative
   `lease_expires_at` and the local cache TTL.

The default cache holds at most 1,024 entries and applies a 15-second local
TTL (`DEFAULT_MAX_GRANT_TTL`) to bound stale reuse during an unnotified
network partition; callers with explicit partition fencing may configure a
different positive `max_ttl`. LRU eviction bounds memory under request churn. Denials, missing/expired
leases, non-finite or structurally over-bound fields, mismatched
task/namespace/claimant fields, and unexpected owner identities never enter the
cache. The same 64-level and 4,096-member limits apply to owner verdicts.
Complete canonical requests and verdicts are each capped at 1 MiB for library
and CLI callers.

The CLI constructs a fresh forwarder for each invocation, so it retains no
grant across processes. A long-lived library consumer can wire its forwarders
into `SyncDaemon(..., claim_forwarders=(forwarder,))` or call:

```python
forwarder.invalidate("PROJ", "RELEASE-2026-07-10", "PROJ/operator-1")
forwarder.observe_events(peer_events)
forwarder.invalidate_owner("hubB")
```

immediately after it observes an authoritative early release, handoff,
superseding claim, or peer sync failure. When registered on `SyncDaemon`,
newly drained peer `release`, `handoff`, and superseding or lease-shortening
`claim`/`task_update` events automatically invoke `observe_events(...)`, and
peer sync failures or wall-time timeouts automatically invoke
`invalidate_owner(peer_id)` so cached grants from a partitioned owner are
evicted immediately instead of lingering until TTL expiry. Omitting the
claimant on `invalidate(...)` invalidates every cached body/claimant and
pending operation for that namespace and task. Call these hooks on the same
event loop as the forwarder.

Invalidation fences old operations through delivery to their waiters, including
responses already completed by the transport but not yet returned to a caller.
Those waiters receive `ClaimForwardProtocolError` with an invalidated-result
reason; the old operation cannot populate the cache or start another retry.
A new call after invalidation starts a fresh owner request, never joins the old
operation, and may itself be denied by the owner. There is no automatic reclaim
on invalidation. The hook still returns only the number of removed cache entries,
not the number of affected pending requests.

An invalidation affects matching requests pending when the hook runs. A later
release notification also fences any matching newer request pending at that
time; consumers must preserve their release-event ordering. The hook neither
cancels a request already sent to the owner nor revokes a result already returned
to application code. Consumers remain responsible for stopping use of previously
delivered leases. Tracking is retained until each old transport and its waiters
settle, including when every waiter is cancelled, and is then removed; historical
identity tombstones do not accumulate. The supplied transport must bound its
own lifetime, as `PeerClaimTransport` does.

## Retry and status semantics

Only transport failures retry. Owner denials return immediately. The retry
policy validates finite positive delays and caps exponential backoff.
Cancellation of one waiter does not cancel a shared in-flight request.

Each CLI invocation atomically adds six counters to
`<state_dir>/claim-forward-status.json` under an owner-only lock:

- `forwarded`: uncached operations begun;
- `granted`: verified owner grants;
- `denied`: authoritative owner denials;
- `failed`: transport exhaustion, protocol refusal, or internal failure;
- `retries`: additional transport attempts;
- `deduplicated`: live-cache hits and shared in-flight waiters.

Invalidated-result refusal counts once per shared operation in `failed`, not
once per waiter. If a verified response completed before invalidation but
delivery was subsequently refused, both the owner-verdict counter and `failed`
can advance: counters record observations, not mutually exclusive final states.

```bash
synapse-fleet forward status \
  --state-dir /var/lib/synapse-fleet/hubA \
  --json
```

On POSIX, the status writer tightens the state directory to `0700`. On native
Windows, newly created state uses a protected current-owner/SYSTEM DACL;
incompatible existing custody is refused. Both backends open a verified
owner-only regular lock without following links, use an owner-only temporary
file, perform file `fsync`, atomic replacement, and directory `fsync`.
Native creation also prepares case-sensitive directory names. Snapshot readers
do not change that attribute: an uninitialised native directory requires
explicit preparation, and existing populated state requires deliberate
migration as described in [journal recovery](journal-recovery.md#native-windows-state).
When a snapshot overlaps the first directory creation, it rechecks the case
flag on the same retained object for up to one second. Only the creator may
configure it. If creation remains incomplete, the snapshot refuses; a dashboard
poll never prepares state or substitutes an empty status for that refusal.
One held no-follow owner-directory descriptor binds the lock, status read,
temporary creation, replacement, cleanup, and directory sync to the same inode;
replacing the configured path cannot redirect the write away from its lock.
Status-file and directory-descriptor close failures use stable library errors.
If the directory or writer lock close fails after replacement,
`ForwardStatusCommitAmbiguousError` reports that the counters may already be
committed. Read-only cleanup failures use `ForwardStatusError` without claiming
that a write occurred. A dashboard must retain its last known counters and
show the read refusal; it must not reset them or retry a committed increment.
Lock acquisition failures use the stable status-error boundary. If explicit
unlock fails, successful descriptor close remains the POSIX release operation;
a close failure follows the same actual commit boundary, independently of
whether the process acquired a lock.
Failures before atomic replacement remain hard status-write errors. A directory
sync failure after replacement raises a commit-ambiguous library error naming
the visible-state boundary. The CLI prints that condition as a warning and
keeps the claim verdict's exit status, so it does not invite a blind retry and
double-count of replaceable operator telemetry.
An interruption before replacement preserves the previous counter snapshot
and closes the writer's owned descriptors and lock. `KeyboardInterrupt`
propagates to the caller. After an interrupted invocation, read the saved
status before deciding whether to retry: interruption alone does not prove
that replacement had not already happened. A dashboard retains its last
verified snapshot while that reconciliation is pending.
Accepted Python integer subclasses are normalized to their underlying integer
value before range checks and accumulation. Custom comparison, conversion or
addition methods cannot bypass the JSON-safe limit or replace the saved sum.
The clock uses the actual numeric value of genuine integer or float subclasses;
custom conversions cannot turn a non-finite timestamp into an accepted value.
Objects that merely report a numeric `__class__` are refused as invalid input.
Counter deltas are JSON-encoded and bounded before state construction; the
exact accumulated document is bounded again before replacement. Status reads
use the same 65,536-byte bound, are stable and no-follow, and reject duplicate
or non-finite JSON fields. Every counter is also bounded to JSON's exact
interoperable integer range, `0` through `2**53 - 1`, on input, accumulation,
and read. A byte or counter overflow preserves the prior readable snapshot.
Corrupt status fails closed; it is never silently reset.
Both readers and writers refuse a multiply linked status file or a directory
at the status path, preserving the existing object and counters. Restore a
single owned regular status file before retrying. The dashboard should show
this custody error alongside the retained snapshot, without resetting counters.

The sibling status lock must also be a single-link regular file with the
expected owner. An aliased or nonregular lock is refused before counters change.
An actual foreign UID or SID on either the status or its lock is refused even
when filesystem permissions allow access. Restore the expected ownership and
lock custody before retrying; readers retain the prior counter generation.

Public status readers acquire a shared lock while writers acquire an exclusive
lock. POSIX uses `flock`; native Windows uses synchronous `LockFileEx` on byte
zero of the same sibling lock file. This prevents a dashboard poll from
blocking native replacement through its open file handle, or observing a
POSIX status inode just unlinked by replacement. Independent readers can
overlap, and readers wait for an active writer before reading a snapshot.
Missing state returns `null` without creating directories or lock files.
Native status without its required sibling lock is refused. Existing
standalone POSIX status remains readable without creating a lock. A UI must
report custody or corruption errors instead of treating them as zero counters.

## Acceptance boundary

The focused two-hub acceptance starts a secured owning hub and a non-owning
edge hub over real loopback WebSockets. It exercises the real Fleet subprocess,
versioned config, token file, owner serving policy, transport retry, exact
retry, competing denial, changed request body, public release, explicit cache
invalidation, deterministic lease expiry, successful reclaim, and bounded LRU
churn.

Delayed-result acceptance also runs the real owner and `PeerClaimTransport`,
holding a decoded response at the transport-return boundary. It releases the
claim through the owner's WebSocket API, lets another claimant acquire it,
verifies that a fresh request is denied while the old grant is refused, then
releases the competing claim and obtains a newer owner epoch. This is a local
transport-boundary test, not a physical multi-host delay experiment.
