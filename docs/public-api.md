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
options are disabled by default and required together. Export failure stops the
run with an error after persisting actual sync status; it never rewrites peer
success/failure evidence. Generation failures retain the previous complete
export with its original timestamps. An error after atomic replacement may
leave the new complete export; no partial JSON is published. The operator
decides whether to resume the daemon.

The envelope contains `version: 1`, `source_id`, `exported_at`,
`advisory: true` and the complete existing `snapshot`. Limits are 4 MiB,
4096 peers and 10000 tasks; oversized exports fail rather than truncate.
Export time and snapshot generation time do not refresh peer observation times.
This is a same-host file bridge, not a remote service or an authority receipt.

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
existing Core 0.99.32 product pin and survive checkpoint replay and pruning.
