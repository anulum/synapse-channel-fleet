<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Public Python API

Fleet keeps its supported package-root API deliberately small. Import these names
from `synapse_fleet`; deeper modules remain implementation surfaces unless another
contract documents them explicitly.

| Name | Contract |
| --- | --- |
| `BackoffPolicy` | Exponential backoff policy for one peer's failed polls. |
| `ClaimForwardExhausted` | Transport exhaustion result that never implies a granted claim. |
| `ClaimForwardMetrics` | Cumulative, bounded forwarding counters for operator status. |
| `ClaimForwardProtocolError` | Fail-closed request or verdict validation error. |
| `CoreCompatibility` | Parsed packaged Fleet/Core compatibility contract. |
| `CoreCompatibilityError` | Inconsistent manifest or installed-Core error. |
| `DoctorReport` | Counts and diagnoses for one bounded deployment check. |
| `ObservedFleetView` | Offline advisory projection of retained peer journals. |
| `PeerDiagnosis` | Health result for one configured peer link. |
| `PeerJournal` | Filesystem-backed, integrity-checked peer event mirror. |
| `PeerLink` | Configuration and runtime state for one followed hub. |
| `LeaseGrantCache` | Bounded cache of exact requests with verified live leases. |
| `ResilientClaimForwarder` | Retry and exact in-flight/lease deduplication over Core forwarding. |
| `RetryPolicy` | Bounded transport retry policy with exponential backoff. |
| `SyncDaemon` | Durable multi-peer synchronization service. |
| `__version__` | Installed Fleet package version string. |
| `build_observed_view` | Fold retained journals into an offline observed view. |
| `diagnose` | Run one bounded, read-only deployment diagnosis pass. |
| `load_core_compatibility` | Load the packaged compatibility manifest. |
| `validate_diagnostic_core_compatibility` | Validate the declared diagnostic N-1 Core. |
| `validate_installed_core_compatibility` | Validate the exact product Core dependency. |

Every callable, class, and exception above carries a NumPy-style runtime
docstring. The package-root facade loads the real owning module lazily so metadata
and diagnostic compatibility checks remain importable under the declared N-1 Core.

## Deployment diagnosis

`diagnose` accepts `max_status_age_seconds=300.0`, a finite, nonnegative age
limit. `DoctorReport.healthy` requires at least one probed peer, a current
snapshot for the diagnosed `local_id`, and no local status or peer findings.
`DoctorReport.status_warnings` is a tuple of local status findings; `to_dict()`
serialises it as the additive JSON `status_warnings` array. Peer reachability
and warnings remain independent of those findings. `status_age_s` is `None`
when status is missing and negative when its timestamp is in the future.
Future status is never accepted, including with a larger age limit. A snapshot
exactly at the limit is current. A fresh snapshot does not prove daemon liveness.

The `doctor` command exposes the same limit as `--max-status-age SECONDS`.
It exits 0 only for a healthy report, 1 for status/peer findings or invalid
persisted status, and 2 for invalid configuration, including a negative or
non-finite age limit. Existing status JSON validation and peer trust checks
remain mandatory.

## Shared-pool reservations (not yet enforced)

`synapse-fleet spend reserve|settle --config FLEET.json --peer OWNER --file
DOC.json` asks a pool owner hub, a Core 0.99.83 hub started with
`--spend-ledger`. A reservation needs the config's `spend` section (version 3;
see [Spend](fleet-configuration.md#spend)): without it `reserve` exits 2 before
it sends anything. The request goes through that peer's config entry:
pinned TLS, client identity, and live federation-store policy enforcement
(revocation, expiry, and namespace grants checked before each attempt) when it
has `trust`, its `token_file`, and the config's `identity` key.

- **Retries.** A retry reuses the same key or usage reference, so the owner
  replays its stored answer.
- **Lost replies.** After a timeout the client waits its first retry delay,
  so the owner can release the name the timed-out connection held, then asks
  `query` for the stored answer before it retries.
- **No local grant.** A grant is never served from a local cache.
- **Usable grant.** A grant is usable only while its owner-stamped expiry is
  more than `--max-clock-skew` seconds away (default 30), and while no recorded
  revocation fences its epoch. It must also answer the request: the same
  `pool_id` and `unit`, a `reservation_id` that is a plain token by Core's rule
  (`[A-Za-z0-9._:/@-]`, 1 to 128 characters, the form `settle` accepts) and an
  epoch of at least 1.
  When the pool has been revoked, the peer that answered (its configured id is
  its hub id) must be the one new owner the latest revocation names. Two
  revocations of that epoch naming different owners make no grant of the pool
  usable, in either order. The client checks all of this when it classifies the
  answer, including a replayed or recovered one, and re-reads the configured
  revocation store at that time, verifying each record under the pinned keys.
- **Headroom.** `synapse-fleet spend status --config FLEET.json --peer OWNER
  --pool ID` reads one pool's bound, settled, outstanding and headroom amounts,
  epoch, window and reading time from its owner. The owner answers only a
  grantee hub of the pool; anything else prints `{"found": false}` and exits 1.
  An owner older than Core 0.99.49 refuses the action, which is reported as
  unavailable (exit 2). The reading reserves nothing.
- **Exit codes for `reserve`.**
  - 0: the grant is admitted and usable.
  - 1: refused, or admitted but fenced by a recorded revocation. A fenced grant
    may still be settled, but it must not start new work.
  - 2: the owner is unavailable, the input is invalid, or spend is not
    configured.

  Settlements are idempotent per usage reference.
- **Revocations.** When an owner fails, its operator signs a revocation of the
  owner's epoch.
  - `synapse-fleet spend revocation add --config FLEET.json --file
    SIGNED.json` records it in the configured store only when one of the
    config's pinned operator keys verifies it.
  - `revocation list --config FLEET.json` prints the records, each verified
    again under the pinned keys.
  - The options `--revocations`, `--dir` and `--keys` were removed; the parser
    refuses them (exit 2).

The owner's ledger bounds reservations, but it cannot stop a provider from
billing. Enforcement stays off until the two-hub evidence and an independent
review are complete.

## Advertised pools (advisory)

`synapse-fleet pools --state-dir STATE [--project P] [--capability C]
[--resource-kind K] [--unit U] [--max-age SECONDS] [--json]` ranks the compute
pools that peer hub owners advertise. It reads the local mirror only.

A hub owner opts in per pool with Core's `synapse entitlements advertise` (Core
0.99.33 or later). The hub journals a redacted, audit-only `entitlement_advert`
row, which carries an alias, the unit, capabilities and eligibility, and per
window an opaque reference, the end time and a remaining-balance bucket. It
never carries ids, labels, credentials or amounts. Fleet mirrors that row like
any other event.

The command:

- validates each row with Core's `validate_advert` and lists a malformed row
  under `rejected`;
- keeps the latest advertisement per (peer hub, alias), because each is a full
  snapshot of that pool;
- excludes an alias advertised by two hubs as `conflicting_authority` and lists
  it under `conflicts`;
- marks an advertisement whose `as_of` is older than `--max-age` (default one
  day) as `stale` and excludes it, but still shows it;
- lists the current, non-depleted windows that pass every filter as
  `candidates`, soonest `ends_at` first, then by bucket (`>50%`, `10-50%`,
  `<10%`, `unknown`);
- lists every other window with its reasons: `conflicting_authority`,
  `account_unusable`, `stale`, `project_not_eligible`, `capability_missing`,
  `resource_kind_mismatch`, `unit_mismatch`, `not_current`, `depleted`.

The result is advisory: it never grants, reserves or spends anything. A
checkpoint keeps the latest advertisement per hub and alias, so pruning the
mirror does not lose it. The command exits `1` when the mirror fails
verification and `2` for a non-positive `--max-age`.

### Live headroom beside the options

`synapse-fleet pools … --live --config FILE [--timeout S] [--attempts N]` adds
the owner's live reading to each option whose alias the operator linked to a
spend pool in the config's `pool_links` (see
[Fleet configuration](fleet-configuration.md#pool-links)). An advert never
carries a pool id, so only the operator can say which alias is which pool. Each
linked pool is read once through the same spend client as `spend status` (the
peer's token, the identity key and the pinned connector, with bounded retries),
and every option gets a `live` entry:

- `found` with the owner's reading (bound, settled, outstanding, headroom,
  unit, window and reading time), for a grantee hub of the pool;
- `not_found` when the owner gives no reading (not a grantee or an unknown
  pool);
- `unavailable` with the reason when the owner cannot be read, never shown as
  zero; an owner older than Core 0.99.49 refuses the read as an unknown action
  and is reported here too;
- `not_linked` when the alias has no link.

The ranking, filters and exit codes stay as above; `--live` only adds
information and reserves nothing. A missing or invalid config or licence, an
identity key that is missing or not a usable Ed25519 key, or a non-positive
`--timeout` or `--attempts`, exits `2` before any owner is read. Without `--live` the
output is unchanged.

## Operational checks

`synapse-fleet ops --config FILE [--max-status-age SECONDS] [--window SECONDS]
[--live] [--json] [--export FILE --source-id ID]` reports each operational check on its own line,
so a green total cannot hide a failed or missing one. Every check is `ok`,
`failed`, `unknown` (no evidence) or `not_applicable`, and names its evidence and
that evidence's time:

- `daemon_alive`: the daemon's status snapshot exists, belongs to this
  `local_id`, is not older than `--max-status-age` (default 300 s) and not
  dated after the clock (a later time means the clock moved back, so it says
  nothing about now; `doctor` rules the same);
- `authenticated_peer` (per configured peer): the peer accepted a pull within
  that window and nothing failed since; a current failure is `failed`, a peer
  never pulled, or one whose last pull is dated after the clock, is `unknown`;
- `replication_fresh` (per configured peer): the peer is caught up and was
  pulled within the window;
- `participant_reachable` (per peer, from the mirror within `--window`, default
  one hour): a participant acted (claim, task update, mail acknowledgement,
  operation record, …) → `ok`; else a message that could not reach its
  recipient → `failed`; else, when participants were seen before, `unknown`
  (no current evidence either way); a peer on which no participant was ever
  seen → `not_applicable`;
- `message_acknowledged` (per peer): Core's delivery receipts judged by each
  message's latest receipt, as Core's attention view reads them; "latest" is
  the highest journal sequence, so a resolution journaled after a clock step
  back still wins: expired or undelivered → `failed`; any receipt still pending
  → `unknown` until it resolves; all resolved → `ok`; no receipt in the window
  → `not_applicable`;
- `task_outcome` (per peer): tasks whose newest operation record is in the
  window, judged by the incident timeline's rules on the effect alone: an
  effect that needs inquiry → `failed`; all known (happened, or verified
  absent, even when a later claim fenced the declaration) → `ok`; none →
  `not_applicable`. Readiness to retry stays with `incident timeline`;
- `reservation_balance` (with `--live [--timeout S] [--attempts N]`, per
  linked pool of `pool_links`): the owner's `spend status` reading → `ok` with
  the headroom; no reading (not a grantee or an unknown pool) → `failed`; an
  owner that cannot be read, or one older than Core 0.99.49, → `unknown`. Each
  of these checks names its pool as `subject`. Without
  `--live` it is one `not_applicable` check; `--live` also verifies the licence.

The total is `ok` only when every check is `ok` (or `not_applicable`); any
`failed` check makes it `failed`, otherwise any `unknown` makes it `unknown`. A
peer's earlier failures — runs of failures that a later success or a daemon
restart ended, kept in the daemon's status as `earlier_failures` — are reported
as `history` on its `authenticated_peer` check and never decide the current
state; the current run of failures is not history. Every failed or unknown
check carries an `alert_key` built from the check, the peer, its `subject` when
it has one (a pool) and the state
only, so a monitor that polls `ops` raises one alert per lasting condition, two
failing pools of one owner stay two alerts, and a new key comes when a
condition changes. Exit
codes: `0` all ok, `1` a check failed or has no evidence, `2` configuration or
export error.

`--export FILE --source-id ID` also writes one owner-only document, schema
`synapse.fleet.ops.v1`, with the time, the source label, the Fleet and Core
versions, the checks and the total, outside the state directory. It holds
states, counts, ids and times only. Every check's detail, a live reservation
failure included, is written with each URI replaced by `<uri>` and each network
address (IPv4 or IPv6, bare or with a port, and `host:port`) by `<address>`, so
the export names what failed without the endpoints the operator configured. The
terminal output keeps the full detail for the operator.

## Observed peer status

### Optional Studio export

`synapse-fleet observed --state-dir STATE --export-file EXPORT --source-id lab`
writes an owner-only, atomic version-one envelope for a separate Core process.
EXPORT must be outside STATE; its parent is an owner-only directory. No stdout
view is emitted when exporting. The existing text/JSON modes are unchanged
without the two export options. Exported data includes remote task titles and
claim identities: grant access only to intended observers.

`synapse-fleet sync run` additionally accepts `--observed-export-file EXPORT`
and `--observed-source-id lab` to export after each persisted cycle. These
options are disabled by default and required together; startup misconfiguration
(unpaired options, invalid `source_id`, or a destination inside `STATE`) fails
before acquiring the writer lock or modifying state. Journal integrity or
detached-root failures stop the run fail-closed. Runtime advisory export limit
or destination I/O failures retain the previous complete export with its
original timestamps, record a bounded `export_error` message in `status.json`
(and `SyncDaemon.last_export_error`), clear it on the next successful export,
and keep peer replication running without rewriting peer success/failure
evidence. An error after atomic replacement may leave the new complete export;
no partial JSON is published.

The envelope contains `version: 1`, `source_id`, `exported_at`,
`advisory: true` and the complete existing `snapshot`. Default limits are 4 MiB,
4096 peers and 10000 tasks (configurable via positive integer bounds on
`export_observed`); oversized exports fail rather than truncate.
Export time and snapshot generation time do not refresh peer observation times.
This is a same-host file bridge, not a remote service or an authority receipt.

### Optional live metrics and health HTTP endpoint

`synapse-fleet sync run --metrics-bind HOST:PORT` (and `SyncDaemon.run(...,
metrics_bind="127.0.0.1:9108")`) starts an optional, read-only HTTP listener
implemented in `synapse_fleet.metrics_http.MetricsHttpServer`. Disabled by
default; invalid bind strings fail before acquiring the writer lock.

- `GET` / `HEAD /metrics`: Prometheus 0.0.4 text exposition (`synapse_fleet_up`,
  uptime, status age, configured/healthy peer counts, and per-peer cursor,
  consecutive/earlier failures, caught-up flag, last cycle events/pages, and
  measured clock skew).
- `GET` / `HEAD /health`: JSON readiness probe (`200 OK` when all configured
  peers have zero consecutive failures and a recorded success; `503 Service
  Unavailable` when degraded).
- `GET` / `HEAD /healthz`: JSON liveness probe (`200 OK` while the daemon loop
  is serving, reporting `ready: true|false` without failing liveness during
  upstream peer outages).

No peer URIs, tokens, certificates, or coordination payload text are exposed.

When using `MetricsHttpServer` directly, repeated or concurrent calls to
`start()` return the same address and preserve the original start time.
Calling `close()` stops the listener and disconnects outstanding clients,
including those still sending headers. An interrupted scrape may receive
no response. Await `close()` before restarting. A new listener with port
`0` can receive a different port.

## Record-keeping export and Ed25519 binding

`synapse-fleet journal export DB [--framework eu-ai-act] [--signing-key FILE]
[--json]` emits a payload-free record-keeping bundle tagged with the selected
compliance framework (`eu-ai-act` by default). When `--signing-key FILE` names
an existing owner-only Ed25519 private key from `synapse merkle keygen`, the
export attaches a `verification` envelope containing both Core's
`merkle_signature` over `merkle` and an Ed25519 `bundle_signature` over the
canonical SHA-256 of the unsigned bundle body (`bundle_sha256`). Missing or
unreadable keys are refused and never created.

`synapse-fleet journal verify-export EXPORT_JSON --verification-key KEY.pub
[--json]` verifies both the Core Merkle signature and the full-bundle Ed25519
signature offline, refusing any tampering with entries, framework tags, counts,
or keys. `synapse-fleet journal retention DB [--framework eu-ai-act]` likewise
records the selected framework without mutating the journal.

Both commands read a consistent prefix of the journal. `--through-seq` ends it at
one sequence number, and `--max-payload-bytes` limits the encoded payloads that
are read, 64 MiB by default; a journal that holds more is refused as a whole.
`--row-mac-key-file` names the key of a hub that authenticates each row, so that
a changed row is refused too.

Peer summaries retain `status_written_at` from the daemon snapshot as UNIX
seconds. It is null when the mirrored peer has no status row, even when another
peer has a status snapshot. Neither rendering nor checkpoint replay refreshes
that timestamp. Consumers can compare it with `generated_at` using their own
freshness policy; Fleet does not infer present health from a historical count.

`consecutive_failures` is now nullable: null means unknown, whereas zero is a
recorded zero. Consumers must not coerce null to zero. A null
`last_success_at` means no success time is available; terminal output says
`unknown`, not `never`. A recorded success alone does not prove the peer is
currently reachable or fully caught up.

Peer rows also retain nullable `caught_up` and `budget_exhausted_reason`.
`caught_up=true` means the recorded drain reached a short page, not that the
peer is currently up to date. False includes partial success and failed polls;
null means no usable observation. A successful poll with zero failures can
still have `caught_up=false` when a page, event or wall-time limit stopped it.
The reason is retained as `pages`, `events` or `wall_time`; a null reason
alone does not prove completion. Terminal output shows these alongside the
snapshot timestamp, without turning them into local coordination authority.

## Further command options

The pages of each task explain the options that it needs. These set waits, limits
and names that seldom change:

| Command | Option | Default | Meaning |
| --- | --- | --- | --- |
| `forward claim` | `--initial-backoff` | `0.5` | Seconds to wait before the second attempt |
| `forward claim` | `--backoff-factor` | `2` | Factor that lengthens each further wait |
| `forward claim` | `--max-backoff` | `10` | Longest wait between two attempts, in seconds |
| `spend reserve` | `--initial-backoff` | `0.5` | Seconds to wait before the second attempt |
| `spend settle` | `--initial-backoff` | `0.5` | Seconds to wait before the second attempt |
| `spend status` | `--initial-backoff` | `0.5` | Seconds to wait before the second attempt |
| `otel export` | `--endpoint` | none | Base address of the OTLP/HTTP collector; Fleet adds the path for traces |
| `otel export` | `--max-nodes` | `250000` | Most events in the federated graph; more refuse the export |
| `otel verify` | `--expect-hub` | none | A hub that the receipt has to name; repeat it, the whole set has to agree |
| `federation add-pin` | `--pin` | none | The pin itself, `sha256:` and 64 hexadecimal digits, in place of `--certfile` |
| `federation remove-pin` | `--pin` | none | The pin to drop, in place of `--certfile` |

## Observed board evidence

Each task returned by `ObservedFleetView.to_dict()` includes
`board_provenance` and `board_conflict`. These retain Core's evidence unchanged:
the display winner's hub, sequence, timestamp and fingerprint, and any unresolved
divergence with its contender fingerprints and resolution metadata.
The terminal labels the winner `[display@hub]` and lists conflicting hubs.
A displayed status is not an authoritative conflict resolution.

Claim-only rows have null board provenance. A null conflict means the retained
mirror contains no unresolved divergence, not that unreachable or absent peers
agree. Peer `last_success_at` remains the separate freshness evidence; replaying
a checkpoint does not make observations fresh. These fields work with the
Core 0.99.83 product pin and survive checkpoint replay and pruning.
