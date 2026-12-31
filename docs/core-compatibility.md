<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Core compatibility contract

Fleet carries one packaged, machine-readable contract at
`synapse_fleet/core_compatibility.json`. It separates three facts that must not
be collapsed into one version string.

## Product requirement

Fleet's current source requires exactly `synapse-channel==0.99.84`, including
the `otel` extra when that Fleet extra is selected. The strict loader compares
the manifest with installed Fleet and Core distribution metadata, Core's hub
wire and federation-store versions, and every public Core symbol imported by
Fleet production modules. A mismatch is an installation or release-gate
failure; the loader performs no network or package-manager work.

Core 0.99.84 is published as an immutable PyPI wheel with SHA-256
`18b734ea7de7edd58a38c57fc7339f89d820f5178c6a329fcab57b10279409ac`
(Verified: <https://pypi.org/pypi/synapse-channel/0.99.84/json>; the wheel
attestation names tag v0.99.84, its `build-release.yml` workflow and source commit
`f757d3227bdd3851c56d607ec24e91a4d8e074c8`). The pin is the latest published
SYNAPSE-CHANNEL release at verification time.
This is released-artifact compatibility evidence; it does not replace the
multi-platform CI, SBOM, provenance, or publication gates owned by the supply-chain release gate.

## Diagnostic test window

Compatibility CI exercises the current product Core 0.99.84 and the previous
diagnostic Core 0.99.5. N−1 is an early warning surface, not an install range:
the wheel metadata remains fail-closed on the single exact product pin. A
successful N−1 run does not authorise production use of N−1.

The product gate requires the installed Core hub wire version to equal the
manifest's exactly. The diagnostic N−1 gate accepts an older hub wire version,
because Core peers negotiate down to the older side, and refuses a newer one.
Core 0.99.5 speaks wire version 2 against the product's version 7. Core moved
from wire 6 to 7 in 0.99.38 by adding the record-only `native_message_record`
verb; Fleet sends no such frame, so the move changes the pinned number only.

## Feature profile admitted with the product Core (0.99.70)

Core 0.99.27 to 0.99.29 add three hub features. Fleet admits the release without
operating any of them, so each is recorded as `core-owned` rather than supported:

| Capability | Core wire | Fleet position |
| --- | --- | --- |
| `session-bound-delivery` | 3 | The `public-v3` mirror keeps `delivered` and `message_seq` from delivery receipts, and `dead_lettered` from immediate ones. Delivery-intent and forwarding rows with no public consumer keep their sequence and kind, with an `_withheld` payload. Fleet observes these records. The participants that acknowledge delivery and authorize execution use Core. |
| `scoped-attachments` | 4 | Core serves and stores objects. `synapse-fleet attachment fetch` reads one object a peer hub's owner granted to this hub (Core's wire-6 peer reads) into a verified local file with a transfer receipt, and with `--import` commits it into this hub's own store through Core's signed upload; the capability stays Core-owned. See [attachment transfer](attachment-transfer.md). |
| `cross-hub-message-forwarding` | 5 | Core owns forwarding and its grants. Use `synapse federation` on the hub to inspect grants. Fleet’s `forward-backlog-view` reports the peer’s outbox backlog in `synapse-fleet doctor` when a health probe is configured. |

Promotion of any of these rows to `supported` needs Fleet code that consumes
the named Core symbols, a binding to the exact product Core version, and a
passing installed-artifact check. Editing the row alone cannot satisfy the
contract. The added `EventKind` members for delivery intents are additive; no
existing kind was removed. The Core public symbols Fleet consumes are otherwise
unchanged in signature from 0.99.26.

Core 0.99.30 added the cross-hub forward backlog to the hub's `/health` and
`/metrics` HTTP surfaces. `synapse-fleet doctor` reads the `/health` field for
peers configured with a `health` probe (capability `forward-backlog-view`,
Fleet-owned). The probe is an HTTP request, not a Core import, so it adds no
consumed symbol. A peer on an older Core is reported as `not-reported`.

Core 0.99.31 changes how a hub may be operated, not the symbols Fleet consumes:

- **Provisioned identity.** A hub bound off loopback (for example on a tailnet
  address), or one declared multi-seat, now refuses to start without
  `--identity-trust` and `--require-identity-binding`. Enrol each seat with
  `synapse identity machine-key --sender NAME --trust FILE`.
- **Peer hubs.** A peer hub granted by `--multihub-serving-policy` proves its id
  with its pinned mutual-TLS client certificate. Fleet's cross-hub forwarding,
  watch and claim routing therefore keep working into an identity-bound hub.
- **Row authentication.** A `--db` hub also authenticates every journal row with
  `DB.rowmac.key`. Back that key up with the log.
- **Unchanged:** the wire version (5), the federation-store version (1) and Core's
  base dependencies.

Core 0.99.32 changes no surface Fleet consumes:

- **Encrypted payloads.** Chat payload envelopes move to version 2, whose
  authenticated data binds a message id and creation time, and a listener opens
  each envelope once. Fleet does not create or open payload envelopes.
- **Message-auth sequence.** The shipped client derives its per-message
  authentication sequence from time, so a restarted client stays above a strict
  floor. Fleet does not sign seat frames.
- **Evidence verification.** `synapse aef trust|export|verify|inclusion` checks a
  hub's AEF evidence offline. It is a Core command, not a Fleet import.
- **Unchanged:** all 76 consumed and capability-required symbols across 27
  modules (compared by signature on both installed wheels), the wire version
  (5), the federation-store version (1) and Core's base dependencies.

Core 0.99.33 adds keyword arguments and event kinds without changing a consumed
signature's existing parameters:

- **Peer registration signature.** `network_fetcher`, `forward_claim`,
  `relay_operator_action` and `forward_dead_letter` accept an optional
  `signer=` (`synapse_channel.core.peer_identity.PeerRegistrationSigner`), which
  signs the first frame like a seat registration. The default `None` leaves the
  frames exactly as before. A signed frame lets an identity-bound hub admit a
  peer whose client certificate a TLS-terminating proxy removed.
- **New journal kinds.** `identity_enrollment` (governed seat-key enrolment and
  revocation) and `entitlement_advert` (an owner's redacted pool advertisement,
  audit-only) are added to `EventKind`. No kind was removed. Fleet's peer
  journal preserves both like any other Core event.
- **Hub-local features.** Strict lease fencing (`--require-fencing-epoch`, forced
  by team-secure) and governed identity enrolment are hub-local and add no
  Fleet import.
- **Unchanged:** the other consumed and capability-required symbols (compared
  by signature on both installed wheels), the wire version (5), the
  federation-store version (1) and Core's base dependencies.

Core 0.99.34 corrects a claim of 0.99.33 and completes the signed follower:

- **Serving grants proven by an identity key.** 0.99.33 admitted a signed peer
  behind a TLS-terminating proxy but served it nothing, because every serving
  grant required the client certificate the proxy removes. A grant may now
  name an `identity_key_id`. The hub then serves a sender whose registration
  it verified under that key against its identity trust bundle.
- **Fleet adoption.** Fleet signs its pulls with the config `identity` key
  (capability `signed-follower-registration`, which consumes
  `peer_identity.PeerRegistrationSigner`,
  `peer_identity.load_peer_registration_signer` and
  `identity_keys.IdentityKeyError`). The proxy and packaged tests prove the
  follower is served only under the granted key.
- **Pool advice.** Fleet's `pools` command validates mirrored
  `entitlement_advert` rows with `entitlement_advert.validate_advert`
  (capability `fleet-pool-advice`), the same schema check the hub applies.
- **Unchanged:** every other consumed symbol, the wire version (5), the
  federation-store version (1) and Core's base dependencies.

Core 0.99.35 adds the pool-owner layer of the spend ledger, and changes no consumed symbol:

- **Spend ledger and peer protocol.** A hub started with `--spend-ledger` owns
  shared pools. It decides reservations in an owner-only ledger and answers
  peer `spend_request` frames behind its multi-hub serving policy. Owner
  failover uses an operator-signed epoch revocation.
- **Fleet adoption.** `synapse-fleet spend` (capability
  `shared-pool-reservations`) consumes `spend_transport.request_spend` and its
  errors, and `spend_epoch.verify_owner_revocation` and `usable_grant`.
- **Unchanged:** all 81 consumed and capability-required symbols (compared by
  signature on both installed wheels), the wire version (5), the
  federation-store version (1), the 35 event kinds and Core's base dependencies.

Core 0.99.36 introduced the grant use-boundary contract retained by 0.99.37:

- `usable_grant` requires `now` and accepts `min_remaining_seconds`. Fleet
  supplies its current clock and configured skew margin on every owner answer,
  including recovered or replayed grants, and reloads verified revocations.
  Expiry and fencing are evaluated by Core rather than duplicated locally.
- Core classifies an interrupted WebSocket upgrade as `SpendTransportError`.
  Fleet retains bounded reserve/query/settle recovery through that public error.
- CLI releases commit an operation-bound `idempotency` event with the release.
  Fleet preserves both journal records; cross-hub ceremonies verify their request,
  response and sequence binding without adding a semantic task dependency.
- In-memory hub forwarding ledgers retire their private SQLite connections;
  persistent journal connection ownership is unchanged.
- Hub wire version advances from 5 to 6 for recipient-hub attachment grants.
  The federation-store version remains 1 and all 90 consumed or capability-required
  symbols across 32 modules remain available. Peers negotiate to the older wire;
  Fleet preserves journals and does not transfer attachment content. The grants
  remain Core-owned until Fleet implements and admits their transfer contract.

The consumed-symbol inventory is derived from production imports and checked
against the packaged manifest. Since Core 0.99.50 every static production Core
import goes through Core's promised federation surface. Since Core 0.99.74 Fleet
imports each name from the one typed module of `synapse_channel.federation_api`
that owns it (`attachments`, `claims`, `evidence`, `health`, `identity`,
`models`, `peers`, `protocol`, `receipts`, `records`, `security`, `spend`), and
the manifest lists the consumed symbols per typed module. A test refuses any
other static Core import, including the flat `synapse_channel.federation_api`
facade. With Core 0.99.70, Fleet's Windows owner-only SID/DACL checks import
five public symbols from this interface at the Windows call sites. Fleet's
inventory covers 119 symbols. The only literal dynamic Core import loads
`synapse_channel` to bind package provenance. The compatibility validator also
reads Core's wire and federation-store versions from the modules that define
them, because the diagnostic N-1 Core predates the interface. It keeps those
two module names, `synapse_channel.core.protocol` and
`synapse_channel.core.federation_store`, in a table and imports through it.
The test therefore also records every Core module name a production source
holds as a string outside an import call, allow-lists exactly those two, and
refuses any other. A module name assembled at run time is outside what the
test can see. Any new Core import therefore requires an explicit contract
update on both sides and review rather than silently widening the seam.

## Receiving-journal adoption in Core 0.99.37

Core 0.99.37 corrects forwarded delivery expiry and recipient-session
supersession. Delivery storage profile 4 binds the server-selected receiving
hub separately from the immutable request origin. The request profile remains
3, the hub wire version remains 6 and the federation-store version remains 1.
All 90 consumed or capability-required symbols across 32 modules and Core's
package dependency requirements are unchanged from 0.99.36.

An existing storage-profile-3 journal containing forwarded deliveries needs
explicit offline receiving-hub binding before startup. Stop every writer,
retain a consistent backup and the original encryption and row-authentication
keys, and follow Core's [receiving-hub recovery procedure](https://github.com/anulum/synapse-channel/blob/v0.99.37/docs/delivery-journal-recovery.md).
Older delivery-aware releases, including 0.99.36, cannot open a profile-4 or
bound legacy journal. Rollback requires a pre-adoption backup; do not downgrade
that journal in place or rewrite its request origin.

Fleet preserves the new binding event as an ordinary Core journal event. It
adds no receiving-hub authority or attachment-transfer shim. Installed-wheel
compatibility admission does not establish physical federation acceptance:
the original workstation/laptop run on 0.99.36 passed bidirectional TLS chat
but failed expiry. Fresh corrected-pair tests must establish expiry, session
replacement and recovery before those outcomes are declared. Direct LAN,
a second Linux server, Windows and 100-terminal capacity remain separate evidence gates.
Dashboard consumers must distinguish peer reachability, replication freshness,
queued or quarantined delivery, recipient acknowledgement and task completion.

## Record keeping from Core, admitted with 0.99.52

Fleet admits Core 0.99.52 directly from 0.99.50. For each surface Fleet reads,
the changes of 0.99.51 and 0.99.52 are:

- **The federation surface (affects Fleet).** `synapse_channel.federation_api`
  holds 110 names, exactly the manifest's inventory.
  - **Gained:** Core's record keeping: `build_export`, `export_to_json`,
    `render_human`, `utc_event_time`, `iter_record_source` with its budgets
    `DEFAULT_MAX_EVENTS` and `DEFAULT_MAX_PAYLOAD_BYTES`, `assess_retention`,
    `render_retention` and `retention_to_json`.
  - **Dropped:** eight lower-level names that only a copy of those modules
    needed (`RunningRoot`, the three record categories, `purpose_for_kind`,
    `load_key_file`, `apply_sqlcipher_key`, `import_sqlcipher_module`), and
    `WIRE_PROTOCOL_VERSION`.
  - **In Fleet:** `synapse-fleet journal export` and `journal retention` now call
    Core's record keeping. Fleet's three copies (`record_keeping.py`,
    `record_keeping_source.py`, `record_retention.py`) are removed. They
    differed from Core's modules only in their imports and in where the
    categories came from (already Core's `purpose_for_kind`). The schema
    `eu-ai-act-record-keeping.v1`, the budgets, the notices and both commands'
    output are therefore unchanged.
  - **The wire version:** the compatibility validator already read it from
    `synapse_channel.core.protocol`, and no Fleet module imported it from the
    surface.
- **Wire and store (no effect).** Hub wire 7 and federation store 1 are
  unchanged. The new requests are Core-local, and Fleet sends none of them:
  `operation_attempt`, `operation_state` and the reads `activity_query`,
  `pending_query` and `owned_work_query`.
- **Journal kinds (no effect).** The new kinds travel through peer journals as
  ordinary Core events, and Fleet preserves them like any other. They include
  `operation_attempt_answered`, `operation_sealed`, and 0.99.51's audit rows for
  token and key sets. The multihub encoding that peer hubs exchange is
  unchanged: the events feed adds its actor and summary after that encoding.
- **Peer tokens (hub options).** A Core hub can read each outbound peer token
  from an owner-only file and reads it again at every attempt, so rotation needs
  no restart: `--multihub-watch-token-file`, `--claim-peer-token-file`,
  `--relay-peer-token-file` and `--message-peer-token-file`. Fleet's own peer
  `token_file` is unchanged. The [partition drill](cross-hub-partition-drill.md)
  names the watch token file.
- **The health probe (no code change).** A hub can guard `/metrics` and
  `/health` with a rotating token set (`--metrics-token-set`). The doctor's
  `health` probe reads its `token_file` again on every probe, so an operator who
  rotates the hub's set replaces that file as well.
- **Everything else (no effect).** Governed operations, the cockpit and
  dashboard, the MCP tools, the notification outbox storage, the Windows fixes
  and the linter target are Core-local and add no Fleet import or frame.

## Scope stops, stop read-backs and task project names, admitted with 0.99.59

Fleet admits Core 0.99.59 from 0.99.52. For each surface Fleet reads, the
changes of 0.99.53 to 0.99.59 are:

- **The federation surface (unchanged).** `synapse_channel.federation_api`
  still holds the same 110 names as in 0.99.52, matching the manifest's
  inventory name by name.
- **Wire and store (no effect).** Hub wire 7 and federation store 1 are
  unchanged. Core's new operation-stop and autonomy-level requests
  (`operation_stop`, `operation_resume`, `operation_level_set`,
  `operation_level_raise`, `operation_level_lower`) are Core-local; Fleet sends
  none of them.
- **Governed operation stops and read-backs (affects Fleet).** Core 0.99.55 to
  0.99.57 journal scope stops (`operation_stopped`), resumes
  (`operation_resumed`), and system-of-record read-backs
  (`operation_stop_readback`) for listed attempts. When an attempt has already
  ended before a stop seals its marker, Core journals `operation_stop_readback`
  rather than `operation_sealed`, and recomputes its
  `synapse.attempt-marker.v1` Git blob before marking the attempt sealed.
  `synapse-fleet incident timeline` and `synapse-fleet ops` now read those rows:
  a listed `sealed` read-back whose marker recomputes against the declared
  intent digest seals the attempt, a recomputed `applied` read-back disagrees
  with an `absent` verification (`UNKNOWN_INQUIRE`), and any standing stop on a
  scope containing a task's declared operation (`operation:<id>`,
  `effect:<kind>`, `project:<namespace>`, or `installation`) holds
  `incident timeline` at `UNKNOWN_INQUIRE` until the scope is resumed.
  `synapse-fleet ops` also counts participant-sent operation, stop and level
  rows as participant activity, while leaving hub-emitted stop-state and
  watcher-trigger rows out of participant reachability.
- **Default project on `synapse task declare` (CLI callers).** Core 0.99.59
  sends the prefix of a `PROJECT/name` identity as the create-only default
  project when `--project` is omitted, keeps the existing scope on a
  re-declaration without `--project`, and leaves a bare identity unscoped.
  `demos/cross-hub/dependency_unblock.sh`
  uses `PROJECT/name` identities, and Fleet's OTel fixture passes `--project`
  explicitly.
- **Record-keeping categories and cockpit mirror (no code change).** Core's
  `build_export` (already called through `synapse_channel.federation_api`)
  categorises 0.99.55 and 0.99.56's `*_audit_overflow` and operation stop/level
  rows automatically. Core 0.99.55's cockpit reads Fleet's unchanged v1
  `observed --export-file` document as an advisory `scope=fleet` view.
- **Everything else (no effect).** Per-seat mailboxes, hub-local liveness,
  MCP attention/acknowledge, file-lifecycle provenance and architecture
  documents are Core-local and add no Fleet import or frame.

## Store-format floor, read-only readers and stop-stranding chain, admitted with 0.99.61

Fleet moves from 0.99.59 directly to 0.99.61; 0.99.60 was not admitted on its
own. For each surface Fleet reads, the changes of 0.99.60 and 0.99.61 are:

- **The federation surface (unchanged).** `synapse_channel.federation_api`
  still holds the same 110 names as in 0.99.59, matching the manifest's
  inventory name by name, and Core's base dependencies are unchanged.
- **Wire, federation store and event-log store format (no breaking change).**
  Hub wire 7 and federation store 1 are unchanged. Core 0.99.60 adds an
  event-log store format record (`user_version` and a one-row `store_format`
  table, format 1) and read-only `EventLogReader`, refusing any newer store
  format without modifying the log (exit 78). Fleet's journal readers continue
  to read Core logs read-only through `iter_record_source`.
- **Stop-stranding chain (Fleet parity already on main).** Core 0.99.61 ends
  an attempt in state `applied` (not `sealed`) on a kept `applied` stop
  read-back (contradicting an executor `not_started` claim), reconciles
  marker-bearing independent verifications in either order against only the
  matched attempt (with no blanket fallback on mismatched markers), and
  reserves bounded per-operation capacity for seals, closing read-backs and
  independent reconciliation beyond an executor's 32-row general limit. Fleet's
  `operation_evidence` already mirrors the `applied` read-back state and
  marker-bound order-independent reconciliation. Fleet's opposing-marker
  contradiction follows Core `main`'s next release and is stricter than a
  0.99.61 hub (answering `UNKNOWN_INQUIRE` where a 0.99.61 hub does not flag
  opposing markers), while its executor-claim contradictions match 0.99.61. The
  per-bucket reserves are hub-side admission accounting and keep the wire
  schema and `record_limit` refusal code unchanged.
- **Chat authority, chat sender attribution, operation effects and declared
  migrations (no Fleet break).** Core 0.99.61 pins that chat frames never
  produce approvals, verdicts or declarations, attributes task-postmortem chat
  strictly to the hub-bound `sender`, restricts operation declarations to the
  five software effect kinds (no physical or equipment effects), and introduces
  declared verifiable migrations (`app-tasks-2`, `spend-ledger-2`) together
  with concurrent first-open fixes for app-task queues and spend ledgers. Fleet
  neither sends chat-based authority records nor declares physical effects, and
  Fleet's spend client continues to talk to `--spend-ledger` over the unchanged
  request/reply contract.
- **Everything else (no effect).** Core 0.99.60's experimental forward event
  feed (`feed_query`, `feed_ack`, `feed_bind`, `feed-read` grant), mailbox
  waiter anchor and offline Core report readers are Core-local and add no Fleet
  import or frame.

## Release sidecar, version-one mirror erratum and internal refactors, admitted with 0.99.63

Fleet moves from 0.99.61 directly to 0.99.63; 0.99.62 was not admitted on its
own. For each surface Fleet reads, the changes of 0.99.62 and 0.99.63 are:

- **The federation surface (unchanged).** `synapse_channel.federation_api`
  still holds the exact same 110 names as in 0.99.61, matching the manifest's
  inventory name by name, and hub wire 7, federation store 1 and Core's base
  dependencies are unchanged. The internal private-access and ownership
  refactors across Core 0.99.62 and 0.99.63 (`FederationBundle.peers()`,
  public `ProtectedPathDescriptors` fields, `ergonomics.cwd_basename()`,
  `SynapseState`'s public publication, epoch and expiry port, and dedicated
  client capacity, takeover and session owners) change no `federation_api`
  name, wire frame or journal format.
- **Release sidecar and `RELEASE` row `via` (Core 0.99.62; surfaced on
  Fleet incident timelines).** Core 0.99.62 lets a connected seat release its
  own claims through a `<seat>-release` sidecar connection (`release_sidecar`
  advertised in welcome). A sidecar `RELEASE` journal row records `owner` and
  `via` alongside `task_id`, while a release from the seat's own socket remains
  `{"task_id": ...}` only. Fleet's peer journals and checkpoints preserve both
  fields verbatim, and `synapse-fleet incident timeline` renders `via` beside
  `owner` (and includes both in `--json` output) for sidecar `RELEASE` rows
  while keeping its existing rendering for owner-socket releases without `via`.
- **Version-one mirror `writer_generation` erratum (Core 0.99.63; v1 closed).**
  Core 0.99.63 accepts a matching `writer_generation` record (`version: 1`,
  uint64 `device` and `inode`, 32 lowercase hex `marker`) as the sole optional
  extra key in both the envelope and `snapshot` of
  `synapse_channel.fleet_mirror_contract.parse_mirror` (dated v1 erratum,
  2026-11-22). Core's dashboard mirror feed now reads journal-leased
  sync-daemon exports carrying `writer_generation` alongside non-leased exports
  without it, every other extra key remains refused at both levels, and version
  one is now closed (any further mirror field requires a version bump).
- **Opposing-marker contradiction parity (Core 0.99.62).** Core 0.99.62
  contradicts opposing `applied` and `sealed` markers on the same attempt,
  bringing Core 0.99.63 into full parity with Fleet's opposing-marker
  contradiction rule and closing the gap noted under 0.99.61.
- **Everything else (no effect).** Core 0.99.62's opt-in approval-load policy
  (`--approval-load-policy`, `approval_load_policy` and
  `approval_load_admitted` journal kinds, `approval_fast_decision` and
  `approval_batch_oversized` attention flags), the git-hook no-identity guard
  and structure-budget schema 3 are Core-local and add no Fleet import or
  frame.

## Component ownership, layered at-rest modules and reader-side journal replay, admitted with 0.99.64

Core 0.99.64 splits the agent client, hub, Agent2Agent bridge, tmux wake bridge,
reader-side journal replay (`synapse_channel.core.journal_replay`) and layered
at-rest encryption (`synapse_channel.core.at_rest_format` and
`synapse_channel.core.at_rest_keys`) into single-owner components. For each
surface Fleet reads:

- **The federation surface (unchanged).** `synapse_channel.federation_api`
  still holds the exact same 110 names as in 0.99.63, matching the manifest's
  inventory name by name, and hub wire 7, federation store 1 and Core's base
  dependencies are unchanged.
- **Public shape changes and edge fix (no Fleet production impact).** Core
  0.99.64 makes the seven protected-write tables on `SynapseState` read-only
  properties returning the component's own dictionaries, types
  `HubAuthConfig.approval_load` as `ApprovalLoad | None`, and stops a boolean
  stop sequence from marking a bound trigger at sequence 1. Fleet production
  modules do not access `SynapseState` tables or `HubAuthConfig.approval_load`.
- **Moved deep import path in Fleet tests.** Core 0.99.64 moves the at-rest
  byte-format constants (`KEY_BYTES` among them) from `core.at_rest` to
  `core.at_rest_format`. Fleet's record-keeping source test now imports
  `KEY_BYTES` directly from `synapse_channel.core.at_rest_format`.

## Renewal, task scope, rotating row-MAC keys and the public multi-hub view, admitted with 0.99.70

Fleet moves from Core 0.99.64 to 0.99.70 in one admission. For each surface
Fleet reads:

- **The federation surface (grown, nothing removed).**
  `synapse_channel.federation_api` grows from 110 names in 0.99.64 to 150 in
  0.99.70. At admission Fleet consumed 114 of them: `RowMacRing`, `JournalInstance`,
  `PUBLIC_VIEW_VERSION`, `public_event_view` and `EventLogReader` are new, and
  `run_root` is no longer one. Hub wire 7,
  federation store 1 and Core's base and `otel` dependencies are unchanged.
- **A forwarded repeat renews the lease (Core 0.99.66).** When the live holder
  repeats a claim through a peer hub, the owning hub now renews it as it renews
  a direct repeat: a fresh epoch and a lease that does not end sooner. Fleet's
  two-hub claim-forwarding acceptance test now expects the fresh epoch.
- **A bare task id is scoped only to its caller's project (Core 0.99.69).** A
  `task declare --project P` of a bare id is refused unless the caller is a
  `P/name` seat. Fleet's OTel fixture now declares through `fleet-otel/agent-a`
  and `fleet-otel/agent-b`, as the cross-hub dependency demo already did.
- **Row-MAC keys rotate in a ring (Core 0.99.69).** `load_or_create_row_mac_key`
  returns a `RowMacKey` or a `RowMacRing`, and `iter_record_source` accepts
  either. `synapse-fleet incident timeline` passes whichever it loads to the
  record source, and its types now name the ring.
- **Store format 2 (Core 0.99.70).** The first 0.99.70 writer that opens a hub's
  journal records format floor 2, which 0.99.69 refuses. Fleet opens hub
  journals only through Core's read-only record source (`?mode=ro`), so it
  records no floor. Follow Core's upgrade note for the hubs themselves.
- **Federated authorisation needs scope grants (Core 0.99.65).** An owning hub
  authorises a federated peer for the request's namespace and requires a scope
  grant. Fleet's claim-forwarding fixtures already carry those grants;
  federated deployments must add the grants Core's 0.99.65 Security entries
  name.
- **The public multi-hub view (Core 0.99.66 and 0.99.67).** Owners serve only
  the public view of each event: claim snapshots without private accounting,
  and constant `{"_withheld": "public-v2"}` stubs for kinds no follower reads.
  Core asks to upgrade followers before owners, and Fleet is a follower. Fleet
  holds and reads only that view: it journals and anchors the view of every row
  of a kind its Core knows, folds and fingerprints the view of every row, and
  every reader that renders or exports mirrored rows reads the view (see
  [the public view in the mirror](journal-recovery.md#the-public-view-in-the-mirror)).
  A kind its Core does not know is journalled as served, which is safe only
  because Core never removes an event kind. Source and mirror Merkle roots
  commit the view and name it in their receipts. View `public-v2` serves no
  delivery receipt `dead_lettered` flag, so the mirrored dead-letter count of
  `synapse-fleet health` is always `0`.
- **The peer journal instance on the pull wire (Core 0.99.65).** Core's network
  and store fetchers expose `last_journal_instance`. Fleet binds each mirrored
  peer to it (see [a replaced peer journal](journal-recovery.md#a-replaced-peer-journal)).

## Pool-bound spend grants from Core, admitted with 0.99.71

Fleet moves from Core 0.99.70 to 0.99.71. For each surface Fleet reads:

- **The federation surface (grown, nothing removed).** `synapse_channel.federation_api`
  grows from 150 names to 151; the new name is `PUBLIC_VIEW_VERSIONS`, and no name
  Fleet imports changed.
- **Wire and store unchanged.** Hub wire 7, federation store 1 and store format 2
  are the same as in 0.99.70, and Core's base dependencies are unchanged.
- **Spend grants.** Core 0.99.71's `usable_grant` takes `expected_pool_id` and
  `owner_hub_id` and fails closed when two verified revocations of the latest
  revoked epoch name different new owners. Fleet carried that rule on top of
  0.99.70 and now delegates to Core's; the case table in
  `tests/test_spend_grant.py` passes unchanged.
- **Public multi-hub view.** Core's current view is `public-v3`, in which
  `delivery_receipt_immediate` also serves `dead_lettered`, and every earlier
  released view stays available, frozen, by version. A Fleet mirror keeps
  `public-v2` by name (`MIRROR_VIEW`): its journal, checkpoints and the Merkle
  roots in its receipts were made under it, and a newer view would change what
  an existing mirror commits. Moving mirrors to `public-v3`, which carries the
  dead-letter count for fleet health, is its own change with its receipt rules.
- **Refusals without a ledger row.** A spend request for an unknown pool or
  from a caller the pool does not grant leaves no ledger row in 0.99.71; the
  owner hub counts it in memory (`spend_unrecorded_refusals`). The requester
  still receives the same uniform refusal.

## Mirrors on the public view `public-v3`

Fleet mirrors now journal Core's view `public-v3` (`MIRROR_VIEW`) and still read
and commit `public-v2` (`MIRROR_VIEWS`). This supersedes the statements above
that a mirror keeps `public-v2` and that its dead-letter count is always `0`.

- **One field tells the views apart.** `public-v3` adds `dead_lettered` to
  `delivery_receipt_immediate`; Core writes that flag on every immediate receipt.
  A withheld stub also names its view, but it is fixed by the kind and the view,
  so it never decides a comparison. An immediate receipt without the flag was
  served or stored under `public-v2`, and every other row reads the same under
  both views. Fleet reads a row's view from the row itself and keeps no record of
  when a peer or Fleet changed views.
- **Re-served rows.** A row stored without the flag and the same row re-served
  with it, or the reverse after an owner is rolled back, are compared under
  `public-v2`: the drain overlap and the replay follower raise no false
  equivocation. Two copies that both carry the flag are compared with it, so a
  changed flag still refuses. The follower always receives the row as stored.
- **Receipts.** A mirror commitment names `public-v3` only when every immediate
  receipt in its range carries the flag, and `public-v2` otherwise; the view is
  fixed before anything is built or signed. Receipts made before this change name
  `public-v2` and still verify. `journal source-merkle --view` chooses the source
  view; a `public-v3` source over a range that holds receipts without the flag is
  refused with the hint to sign it under `public-v2`.
- **Health.** `dead_lettered_messages` counts flags that are `true`;
  `dead_letter_unmeasured_receipts` counts immediate receipts whose flag is
  absent or not a bool, and never moves the level. The health policy is
  version 2.
- **Core surface.** Fleet now also consumes `PUBLIC_VIEW_VERSIONS` and refuses to
  start if a view it commits is not a released Core view.

## Core 0.99.72 admission

The exact product pin and its OpenTelemetry extra use the published
Core 0.99.72 wheel. The compatibility validator checks the installed
distribution against Fleet's consumed Core symbol inventory, hub wire
version 7 and federation-store version 1.

Core 0.99.72 adds model routing and account-bound allowance readings,
local guardrails, and signed MCP registry inspection with authenticated
key rotation. Operators use those tools through Core. This release also
requires finite operation-grant expiries and creates managed Claude Code
plugin files with owner-only permissions.

## Core 0.99.84 admission

A lease that runs out leaves its row in the journal, so a reader no longer takes an ended
claim for an open one. Mail for the send-only name of a seat (`<seat>-tx`) reaches that
seat, and a sender can mark a report that expects nothing with `synapse send --notice`.
`synapse compact` can remove outbox rows that were settled long ago. Of the 26 Core
modules in Fleet's compatibility contract one differs from 0.99.83, `core.protocol`: its
comparison of targets knows the send-only name, and the constant that Fleet reads,
`WIRE_PROTOCOL_VERSION`, is unchanged. The public federation interface is unchanged too.
The base and OpenTelemetry requirements, all three dependency hash lists, the PEP 751 lock
and the release SBOM use the same version. The diagnostic profile remains at 0.99.5. The
runtime checks still require wire version 7, federation-store version 1 and all consumed
Core symbols.

## Core 0.99.83 admission

An author can no longer approve the author's own object, even with an accepted
verdict of somebody else. A message to several names says which of them it did not
reach, and `synapse send` then exits `4`. A Git publication record refuses a password
or a token in every address of its repository name. None of the 26 Core modules in
Fleet's compatibility contract differs from 0.99.82, and the public federation
interface is unchanged. The base and OpenTelemetry requirements, all three dependency
hash lists, the PEP 751 lock and the release SBOM use the same version. The diagnostic
profile remains at 0.99.5. The runtime checks still require wire version 7,
federation-store version 1 and all consumed Core symbols.

## Core 0.99.82 admission

The author of a change can no longer approve it with their own verdict, and a
hub no longer grows by the size of its relay log. On Windows, Core now closes
new key files and other private files to the other accounts of the machine.
Of the 26 Core modules in Fleet's compatibility contract five differ from
0.99.81. `core.receipt_signing` writes a new signing key through that owner-only
path. `core.protocol` counts a wire version below one as none, as Fleet does, and
names the frames that settle an operation. `core.causality_otel` gives a trace
identity to a task name that holds half of a UTF-16 pair as well.
`core.multihub_claim_transport` and `core.operator_relay_transport` only mark the
methods of their internal protocols as abstract. The public federation interface
is unchanged. The base and OpenTelemetry requirements, all three dependency hash
lists, the PEP 751 lock and the release SBOM use the same version. The diagnostic
profile remains at 0.99.5. The runtime checks still require wire version 7,
federation-store version 1 and all consumed Core symbols.

## Core 0.99.81 admission

Core now reads its journal instance record exactly as stored and refuses a
malformed one, where 0.99.80 converted it. On Windows, a `synapse wait` bound to
its parent ends when that parent exits. Of the 26 Core modules in Fleet's
compatibility contract only `core.peer_identity` differs from 0.99.80, in one
docstring; its code is the same. The base and OpenTelemetry requirements, all
three dependency hash lists, the PEP 751 lock and the release SBOM use the same
version. The diagnostic profile remains at 0.99.5. The runtime checks still
require wire version 7, federation-store version 1 and all consumed Core
symbols.

## Core 0.99.80 admission

Core now includes the identity Git signing command and the previous
single-frame federation fix. Install Fleet and its exact Core dependency together.
The base and OpenTelemetry requirements, all three dependency hash lists,
the PEP 751 lock and the release SBOM use the same version. The diagnostic
profile remains at 0.99.5. The runtime checks still require wire version 7,
federation-store version 1 and all consumed Core symbols.

## Core 0.99.78 admission

The exact product pin and its OpenTelemetry extra use the published
Core 0.99.78 wheel, with both hash locks, the PEP 751 lock and the
supply-chain provenance input. The compatibility validator checks the
installed distribution against Fleet's consumed Core symbol inventory, hub
wire version 7 and federation-store version 1, which are unchanged.

Between 0.99.74 and 0.99.78 Core bounds the nesting depth of every JSON
document it decodes, adds Claude Code continuity hooks, directed requests that
expect a reply and file records for undelivered messages, enforces stream
lifetimes and reports a hub's name conflict as a conflict. Its OpenTelemetry
extra now names `opentelemetry-api`, which Fleet's locks already carried.
Fleet's consumed symbols are unchanged.

## Core 0.99.74 admission

The exact product pin and its OpenTelemetry extra use the published
Core 0.99.74 wheel. The compatibility validator checks the installed
distribution against Fleet's consumed Core symbol inventory, hub wire
version 7 and federation-store version 1, which are unchanged.

Core 0.99.74 fixes the `synapse seat-hold` session ledger on Python 3.11 and
mailbox dormancy for seats that send through a separate sending identity,
names the refused symlink in secure file errors, and exports the public view
versions from the typed peers module. Its Git commands run with standard input
closed and a finite deadline. Fleet's consumed symbols are unchanged.

## Capability ownership and release state

The current manifest schema is v3. It names the four evidence profiles by
what they demonstrate (`cross-hub-audit-equality`,
`cross-hub-dependency-unblock`, `cross-hub-partition-recovery`,
`cross-hub-federated-otel`) and refuses a v2 manifest. Schema v2 added a
strict `capability_support` matrix. `supported` means the published Core pin
and this Fleet package can execute the named Fleet surface;
`core-owned` means Fleet deliberately preserves evidence but does not duplicate
Core's local coordination/security/client implementation; and
`pending-core-release` records source-complete integration that cannot become a
product claim until an immutable Core release is published and the exact pin is
advanced. In particular, client-mTLS following and minimized Fleet health are
Fleet-supported. Core 0.99.70 preserves content-bound task-parent semantics
that Fleet's version-two checkpoint preserves across current causal heads, and
retains the released multi-hub serving policy and secure relay/dead-letter
route. These surfaces are bound to their required symbols in that exact
installed artifact.

Each capability also declares one promotion gate. Fleet-owned implementations
use `fleet-source`; deliberately unimplemented Core-local surfaces use
`core-ownership`; and every Core/shared product claim uses `installed-core` with
a canonical non-empty module/symbol inventory. A supported `installed-core`
capability must bind `released_core_version` to the exact product pin. A pending
capability must leave that version empty while retaining the symbols a future
release must provide.

The installed-artifact validator imports and verifies those symbols only for
supported capabilities. Therefore changing a pending row's `status` is not a
promotion: the strict parser first requires the exact released product version,
and the artifact gate then requires the pinned installed Core to expose every
declared module and symbol. Advancing support requires a real immutable Core
release, an exact metadata/manifest pin update, and a passing installed-artifact
check; a JSON assertion alone cannot satisfy the contract.

## Immutable evidence profiles

The four cross-hub implementation receipts remain bound to Core 0.99.2, their exact
Fleet commits, and their exact wheel SHA-256 digests. Raising the product pin
does not rewrite those facts:

- signed audit equality — `015b145c537c64b03334bc090bdba5ad04299506`;
- dependency unblock — `dda17fcd1f28b21f49ca438389a08f0518c91d27`;
- partition recovery — `2c39a7a8a5698ecedac4775851daca50c70655b7`;
- federated OpenTelemetry — `1a19f4fddd5bf325426ab7bb62b752fd22682f1e`.

Those profiles describe historical implementation evidence only. Fresh soak,
physical-host, collector-view, and delivery evidence must record a new exact
Fleet/Core artifact pair separately.

## Operator and release checks

For an installed candidate, run the focused contract cohort:

```bash
python -m pytest -q tests/test_core_compatibility.py tests/test_core_contract.py
```

The compatibility workflow owns installation of each diagnostic matrix member.
Runtime Fleet code never resolves, downloads, or substitutes a Core package.
