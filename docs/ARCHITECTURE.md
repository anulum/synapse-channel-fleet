<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Fleet module map

This page places every module of the `synapse_fleet` package in one subsystem
and gives the first line of its docstring. The
[architecture overview](https://github.com/anulum/synapse-channel-fleet/blob/main/ARCHITECTURE.md)
describes how the subsystems work together, and the
[public Python API](public-api.md) lists the supported package-root exports.
A test holds this page to the package: a module added, renamed or removed
without updating it fails the build.

## Command line

The `synapse-fleet` binary. Each command group has its own module, so the root parser stays small and a command's logic lives beside its subsystem.

| Module | Responsibility |
| --- | --- |
| `cli` | ``synapse-fleet`` — the fleet operator surface. |
| `fleet_cli_parser` | Compose Fleet command groups without coupling them to command execution. |
| `argparse_types` | Represent the argparse subparser action in static and runtime checks. |
| `sync_run_cli` | Operator ``sync run`` CLI command composing the durable sync daemon. |
| `sync_cli_config` | Keep versioned config resolution and legacy conversion out of the root CLI. |
| `sync_cli_scheduling` | Keep sync scheduling options and progress text out of the root CLI. |
| `sync_status_cli` | Render persisted daemon status without adding command logic to the root CLI. |
| `doctor_cli` | Operator ``doctor`` CLI command and configured-peer maintenance probe. |
| `health_cli` | Operator ``health`` CLI command over retained peer mirrors. |
| `observed_cli` | Operator ``observed`` CLI command for viewing and exporting mirrored state. |
| `journal_cli` | Expose peer-journal maintenance and snapshot observation commands. |
| `federation_cli` | Operator ``federation`` CLI command over ``cert_lifecycle``. |
| `claim_forward_cli` | Configure and run claim forwarding without growing the root CLI. |
| `attachment_cli` | ``synapse-fleet attachment fetch``: bring one granted object from a peer hub. |
| `spend_cli` | ``synapse-fleet spend``: ask a configured pool owner hub, and keep its revocations. |
| `pools_cli` | Operator ``pools`` CLI command and ``--live`` pool-owner reporting. |
| `incident_cli` | Expose the read-only incident timeline on the fleet command line. |
| `ops_cli` | ``synapse-fleet ops --config FILE``: every operational check on its own line. |
| `otel_cli` | Expose verified Fleet-mirror traces through Core's production OTLP adapter. |
| `maintenance_cli` | Render one nonmutating Fleet maintenance preview from real CLI inputs. |
| `record_keeping_cli` | Expose snapshot export and calendar retention on an existing event journal. |

## Configuration, credentials and licence

Everything read from the operator before a socket opens. Documents are decoded strictly, secrets are read just in time from owner-only files, and the signed licence is verified offline.

| Module | Responsibility |
| --- | --- |
| `fleet_config` | Decode Fleet runtime configuration without coercion or inline secrets. |
| `trust_config` | Decode the versioned operator trust configuration without coercion. |
| `trust_policy` | Validate captured federation-store and certificate bytes. |
| `federation_trust` | Assemble one immutable trust snapshot before every peer poll. |
| `peer_identity` | Define the single peer identifier rule shared across Fleet modules. |
| `peer_identity_config` | Load the configured identity key that signs the follower's pull frames. |
| `token_source` | Read peer bearer tokens without placing their values in process arguments. |
| `safe_input_files` | Read operator input files without following path symlink components. |
| `json_bounds` | Bound JSON nesting before invoking the interpreter's encoder or decoder. |
| `finite_numbers` | Read a number of a document as a finite float, or as nothing when no float can hold it. |
| `licence_gate` | Verify a signed Fleet licence locally before commercial runtime use. |
| `cert_lifecycle` | Rotate and revoke a peering's certificates and signing keys. |
| `pinned_transport` | Client TLS material that trusts exactly one pinned certificate. |
| `authority_profile` | Write down which node may decide, and refuse a restored older snapshot. |

## Sync service

The durable follower: the scheduler picks due peers, each drain is bounded, and every changed trust or token generation rebuilds the transport before it is used.

| Module | Responsibility |
| --- | --- |
| `sync_daemon` | The follower loop as a durable service. |
| `sync_scheduler` | Run due peers concurrently without exceeding one shared ceiling. |
| `peer_drain` | Drain one peer within page, event, and elapsed-time limits. |
| `sync_status` | Operator-facing status of the sync daemon. |
| `daemon_lifecycle` | Drain the CLI daemon on stop signals and restore the caller’s handlers. |
| `systemd_notify` | Emit systemd readiness, watchdog, and stopping notifications over AF_UNIX. |
| `metrics_http` | Serve live ``SyncDaemon`` Prometheus metrics and JSON health over HTTP. |
| `live_trust_fetcher` | Rebuild the peer fetcher before a changed trust generation is used. |
| `live_token_fetcher` | Rebuild a peer transport when its just-in-time token changes. |
| `peer_transport_selection` | Select per-peer event fetchers, TLS probers, and configured trust loaders. |
| `peer_probe_failure` | Classify peer refusals from transport metadata without interpreting exception text. |
| `wire_compatibility` | Carry Core's negotiated wire result into Fleet operator surfaces. |
| `core_compatibility` | Load and verify Fleet's product, test-window, and evidence Core contract. |
| `core_compatibility_runtime` | Compare the packaged Core contract with one installed environment. |

## Peer journal

The per-peer mirror. A page is validated before any write, the journal is made durable before the cursor moves, and segments, checkpoints, retention and Merkle commitments are verified rather than trusted.

| Module | Responsibility |
| --- | --- |
| `peer_journal` | Coordinate strict journal decoding, durable writes, locking, and repair. |
| `journal_codec` | Validate complete event batches before I/O and decode journals exactly. |
| `journal_storage` | Order journal and cursor persistence so a cursor never leads durable data. |
| `journal_segments` | Seal, enumerate, and verify per-peer JSONL segments plus the active suffix. |
| `journal_manifest` | Encode the ordered checksum chain for one peer's sealed segments. |
| `journal_manifest_codec` | Encode canonical JSON and reject ambiguous manifest envelopes. |
| `journal_policy` | Validate the two limits that seal a mutable journal segment. |
| `journal_atomic` | Persist manifests, checkpoints, and retention plans with fsync ordering. |
| `journal_seal_plan` | Persist write-ahead seal intent and classify atomic temporary filenames. |
| `journal_seal_recovery` | Reconcile write-ahead seal plans and verified interrupted atomic temp files. |
| `journal_lock` | Hold one kernel-backed exclusive writer lease for the daemon lifetime. |
| `journal_inspection` | Classify per-peer journal integrity, cursor state, and repairability. |
| `journal_recovery` | Represent journal verification and narrowly permitted cursor recovery. |
| `journal_rebind` | Archive one peer's mirror and clear it so the peer binds afresh. |
| `journal_inventory` | Enumerate retained peers beneath one held owner state root. |
| `journal_snapshot` | Read a Fleet state directory without a writer lease and without changing it. |
| `journal_directories` | Open owner-only journal directories that must already exist. |
| `journal_filesystem` | Select descriptor-relative journal metadata operations for the actual host. |
| `journal_instance_binding` | Validate and encode the journal instance a peer's store reports. |
| `journal_schema_versions` | Choose the field set a persisted journal document is read with. |
| `journal_checkpoint` | Persist a self-verifying Core fold plus order-preserving replay anchors. |
| `journal_checkpoint_ops` | Relate versioned checkpoints to the current durable journal chain. |
| `journal_checkpoint_causality` | Preserve exact Core observed-board causality and cycle detection across pruning. |
| `journal_replay` | Fold checkpoint anchors plus verified suffixes through Core's public semantics. |
| `journal_retention` | Prune immutable evidence through a verified checkpoint transactionally. |
| `journal_retention_plan` | Persist enough intent to roll back or finish an interrupted prune. |
| `journal_public_view` | Apply Core's public multi-hub view to the events a Fleet mirror holds. |
| `journal_merkle` | Derive Core-compatible RFC 6962 roots from source databases and mirrors. |
| `journal_audit_receipt` | Build and verify signed Merkle commitments for Fleet peer mirrors. |
| `journal_audit_signing` | Build standard Core-signed receipts from source and mirror Merkle roots. |
| `journal_audit_files` | Read strict audit-receipt JSON and validate its Merkle commitment fields. |

## Read-only operations

Diagnosis, observation, incident and maintenance views. They read the mirror, status and live probes, and change nothing.

| Module | Responsibility |
| --- | --- |
| `doctor` | Operator diagnosis of a fleet deployment (``synapse-fleet doctor``). |
| `fleet_health` | Aggregate Core fleet-health and partition lifecycle evidence offline. |
| `forward_backlog` | Read how many forwarded chats a peer hub still waits to deliver. |
| `forward_backlog_probes` | Build the doctor's forward-backlog probes from a versioned Fleet configuration. |
| `observed_view` | Render peers' coordination state from the daemon's mirror — offline. |
| `observed_export` | Write an explicitly requested, advisory snapshot for a separate Core process. |
| `ops_view` | Report each operational check on its own, so a green total can never hide a failure. |
| `ops_mirror` | Judge participant reachability, message acknowledgement and task outcome from the mirror. |
| `incident_timeline` | Answer retry, staleness, and recovery questions from durable records. |
| `incident_verdicts` | The fixed verdict names an incident timeline gives each task. |
| `operation_evidence` | Answer the recovery question from a Core hub's operation records. |
| `recovery_adapter` | Ask whether a mutation already happened, and do not repeat it. |
| `maintenance_preflight` | Check a Fleet replacement before a working daemon enters maintenance. |
| `maintenance_material` | Validate signed licences, token sources and pinned TLS material. |
| `maintenance_dependencies` | Read service and tunnel process state without changing them. |
| `maintenance_recovery` | Verify retained rollback custody and fresh cursor progress after a change. |
| `maintenance_rollback` | Compare retained rollback journals and bind their exact state to SHA-256. |
| `maintenance_report` | Bounded, content-free findings for maintenance and recovery decisions. |
| `record_keeping_signing` | Sign and verify framework-tagged record-keeping exports using Core Ed25519 keys. |

## Work across hubs

Claim forwarding, attachment transfer and pool spending. Each asks the owning hub and accepts only a verified answer; a denial or a malformed verdict is never cached or guessed.

| Module | Responsibility |
| --- | --- |
| `claim_forwarding` | Lease-correct retry, exact deduplication, and metrics over Core forwarding. |
| `claim_forward_transport` | Bind Core claim forwarding to one just-in-time per-peer credential. |
| `claim_forward_protocol` | Canonicalise requests and validate deep owner-result snapshots. |
| `claim_forward_cache` | Retain verified live grants under bounded exact request fingerprints. |
| `claim_forward_status` | Accumulate claim-forward counters under a small atomic file lock. |
| `attachment_fetch` | Fetch one attachment a peer hub's owner granted to this hub, and prove it arrived whole. |
| `attachment_import` | Commit one verified object into the local hub's attachment store. |
| `attachment_staging_lock` | Give one transfer exclusive custody of an object's attachment staging. |
| `spend_client` | Ask a pool owner hub for reservations and settlements, and never guess a grant. |
| `spend_client_config` | Assemble the owner transport from the peer and Fleet configuration. |
| `spend_grant` | Decide whether a grant is usable: Core's rule, with the pool and the answering owner bound. |
| `spend_keys` | Validate the operator public keys that may sign a pool owner's revocation. |
| `spend_revocations` | Keep verified owner revocations so no grant of a fenced epoch starts new work. |
| `pool_adverts` | Fold hub owners' redacted pool advertisements into advisory, ranked options. |
| `pool_live` | Add the owner's live headroom reading to each advertised pool option the operator linked. |

## Telemetry

OpenTelemetry records built from several hubs' verified mirrors, under a bounded privacy profile, with a receipt for each collector push.

| Module | Responsibility |
| --- | --- |
| `federated_otel` | Build globally stable OpenTelemetry records from several hubs' event logs. |
| `otel_capture` | Reconstruct Core's exact SDK-independent projection from raw OTLP bytes. |
| `otel_export_logs` | Keep collector-controlled SDK diagnostics out of the operator response. |
| `otel_journal` | Load complete, fresh multi-hub evidence before an OTel network export. |
| `otel_privacy` | Define and verify the bounded Fleet OpenTelemetry privacy profiles. |
| `otel_receipt` | Bind one successful collector push to its verified Fleet input and spans. |
| `otel_receipt_io` | Publish and load strict owner-only OTel export receipts. |

## Windows platform

Native NT handles and locks, so the Windows build keeps the same no-follow, owner-only and single-writer guarantees as POSIX.

| Module | Responsibility |
| --- | --- |
| `journal_lock_windows` | Acquire a no-delete-shared root and one exclusive diagnostic lock handle. |
| `journal_windows` | Retain NT directory descriptors across no-follow traversal and creation. |
| `claim_forward_status_windows` | Protect counter replacement with a real synchronous Windows byte-range lock. |
| `maintenance_process_windows` | Observe an exact Windows PID without requesting process mutation rights. |
| `otel_receipt_windows` | Publish owner-only receipts through retained Windows directory and file handles. |
| `nt_file_api` | Bind native NT APIs lazily and transfer raw handles into owned CRT descriptors. |
| `nt_file_ops` | Open and mutate NT objects beneath held directories without path fallbacks. |
| `nt_file_security` | Create private NT objects at birth and validate their held security records. |
| `nt_file_types` | Describe NT filesystem records without host-dependent C integer widths. |
