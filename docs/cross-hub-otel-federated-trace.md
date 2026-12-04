<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Cross-hub federated OpenTelemetry trace

This ceremony drains at least two dedicated hubs into one Fleet state
directory, projects their verified journals as one federated causal trace, and
pushes the result through Core's OTLP/HTTP exporter. The shipped entry point is
[`demos/cross-hub/otel_federated_trace.sh`](../demos/cross-hub/otel_federated_trace.sh).
An installed Fleet environment provides it at
`/opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/otel_federated_trace.sh`.

Use `OTEL_CROSS_HUB_VALIDATOR` to override the bundled validator. If the
ceremony reports a retired override, remove that setting from the environment
before retrying. An empty value still counts as set.

A positive local verdict proves that a collector-side raw OTLP request contains
the exact stable span identities, service, hub set, trace count, and resolvable
cross-hub links committed by the Fleet export receipt. It does **not** prove
that the hubs ran on different physical hosts or that Grafana or Jaeger
rendered the accepted batch. Both local-proof flags remain false.

## Evidence contract

The export and offline phases establish all of the following:

1. Fleet completed a real sync cycle using its versioned configuration;
2. the export state contains at least two complete, unpruned peer journals;
3. status, cursor, journal tail, freshness, failure, caught-up, and clock-skew
   evidence agree for every peer before any collector request;
4. event spans use stable `(hub_id, local_seq)` identities, so equal local
   sequence numbers on different hubs do not collide;
5. at least one recorded cross-hub causal edge becomes a resolvable span link
   labelled `federation:<basis>`;
6. Core's production exporter reports that it sent every projected span;
7. the owner-only receipt binds the bounded attribute profile, projection
   digest, span-identity digest, collector base and traces endpoint, service
   name, counts, and each hub's cursor, event range, RFC 6962 root, freshness,
   and clock measurement; and
8. the offline verdict binds that receipt to the exact raw OTLP request body
   captured at the collector boundary.

The receipt is created only after collector acceptance. Collector acceptance
and receipt publication cannot be transactional: if the collector accepts but
the local new-only write loses a race or fails, the command returns failure and
there is no positive receipt. Preserve the collector record as an unmatched
failed attempt; do not reconstruct a receipt manually.
If another writer occupies the receipt target while the collector accepts the
request, its bytes remain intact and the CLI reports the collision. Keep that
accepted request separate from a later successful export and its receipt.
Invalid journal evidence is refused before a collector request; the original
evidence remains available for investigation and explicit recovery.
The status snapshot must be a regular readable file. A directory at
`status.json` or a file whose reads are denied is refused before export;
journal and cursor bytes are preserved. Restore the valid status file and its
owner permissions before retrying. Cross-platform tests exercise actual
Linux file modes and Windows read-denial ACLs, verify permission restoration,
and obtain a healthy snapshot from the restored state.

The installed `synapse-fleet otel export` and `otel verify` commands support
Linux and Windows. Linux receipts use mode `0600`; Windows receipts receive a
protected owner DACL at creation. Native Windows publication retains the
parent and exclusive file handles through file and directory flush, and
deletes an unpublished file through its original handle. Reading refuses
reparse traversal, aliased files, unsafe permissions and unstable bytes.
Existing parent permissions and case-sensitivity settings are preserved.
The shell ceremony below requires a POSIX shell; it is separate from the
cross-platform CLI. CLI failures expose fixed operator messages, with explicit
authored refusals for receipt collisions and requested hub/link constraints.
Collector-controlled SDK diagnostics from the exporting thread are replaced
with fixed text; unrelated threads retain their normal logging. Failed
collector requests never produce a positive export receipt.

With `--require-federation-link`, two valid hub journals without a recorded
cross-hub edge are refused before any collector request or receipt creation.
The refusal preserves journal and status bytes. Exporting those independent
traces without the option records zero federation links in the receipt; it
does not establish a causal connection between the hubs. Omitting `--json`
prints the same verified span, trace and link counts with the receipt path.

## Prerequisites

- Install the provided Fleet wheel with its `otel` extra. Its interpreter must
  contain Fleet, Core's pinned `otel` extra, the OpenTelemetry SDK, and the OTLP
  protobuf package.
- Use at least two dedicated demonstration hubs with distinct `--hub-id`
  values. Do not use production journals: coordination logs can contain
  identities, task names, repository paths, and claims.
- Prepare one owner-only Fleet configuration whose peer set and `state_dir`
  exactly match the `--hub` and `--state-dir` values passed below. Credentials
  stay in that versioned configuration's owner-only token files.
- Stop any daemon that owns the selected state directory for the default
  writer-locked export. When operating a continuous sync daemon, pass `--live`
  to `synapse-fleet otel export` (`allow_live_reader=True`) to read a
  consistent, held-root snapshot without acquiring the writer lock; active or
  interrupted prunes are still refused, and concurrent daemon status updates
  trigger bounded snapshot retries before failing closed.
- By default, pruned peer mirrors are refused so an export cannot silently
  omit historical prefix events. Pass `--allow-pruned`
  (`allow_pruned_window=True`) to export the verified retained suffix after
  retention pruning; schema-3 export receipts cryptographically record each
  pruned hub's `pruned_through_seq` alongside `first_seq = pruned_through_seq
  + 1` and `last_seq = cursor` so offline verification distinguishes retained
  windows from complete sequence-1 histories.
- On pinned Core `0.99.71`, OTLP push emits federated trace spans only; live
  daemon and per-peer operational metrics are exposed via
  `synapse-fleet sync run --metrics-bind HOST:PORT` (`/metrics`, `/health`,
  `/healthz`).
- Discipline every hub clock against the same reference and retain the
  measurement command, timestamp, uncertainty, and `local clock minus
  reference clock` result.
- Prepare an operator-controlled OTLP/HTTP receiver that both forwards or
  stores the trace batch for the selected backend and preserves the exact raw
  body of the accepted `POST /v1/traces` request as a new mode-`0600` file.

The ceremony accepts a collector base such as `http://127.0.0.1:4318`, not the
signal suffix. Core appends `/v1/traces`. Embedded credentials, query strings,
fragments, and pre-appended `/v1/traces` are refused. Raw tokens, token files,
collector headers, arbitrary collector commands, and capture commands are not
accepted. Configure and record the receiver outside the script.

## Attribute privacy profiles

Every export chooses one of two exact profiles. `structural` is the default and
omits `synapse.owner`, `synapse.paths`, `synapse.text`, and
`synapse.worktree` before the projection reaches Core's OTLP adapter. Stable
hub/event/task identity, lifecycle status, kind, sequence, service, and causal
links remain available for trace reconstruction.

`diagnostic` explicitly opts in to those four potentially sensitive keys. Use
it only for an owner-controlled collector and evidence directory after
reviewing the source journals' data classification. There is no free-form or
environment-selected profile. The exact profile is hashed into the export
receipt, printed by online and offline commands, and rechecked against the raw
collector protobuf. Schema-one receipts created before schema two remain verifiable
and are interpreted as the former diagnostic behavior; schema-two receipts
remain verifiable as uncorrelated exports; new receipts use schema three and
always declare the profile and the correlation fields below.

## Correlated export (correlation contract v1)

`synapse-fleet otel export --correlate` also places each hub's recorded model
usage, claim denials and operation records into their task traces, following
Core's correlation contract `synapse.correlation.v1`. Core reads the facts
from each hub's journal; Fleet gives every correlation span the global
`(hub_id, local_seq)` span id, and an operation's outcome and verification
spans hang from the declaration's span on the same hub. Each correlation span
carries exactly the contract's attributes, so it carries no `synapse.hub_id`;
its span id names the hub. Operation targets, observations, evidence digests,
prompts and completions are never read or emitted in either profile. Agent
identities that the contract requires (`synapse.operation.sender`) are
emitted as recorded in both profiles; the `structural` profile still withholds
`synapse.owner`, `synapse.paths`, `synapse.text` and `synapse.worktree` on
coordination spans.

A correlated projection carries the contract name and its schema URL on the
OTLP resource. Schema-three receipts record `correlation_contract`,
`correlation_span_count`, `correlation_uncorrelated_events` and
`correlation_unreadable_events`; the span count must equal the event spans,
task roots and correlation spans together, and a receipt without a contract
counts no correlation record. `otel verify` prints the contract and its span
count. The offline validator accepts integer and float values on correlation
spans, takes the two record counts from the receipt because OTLP does not carry
them, and refuses a capture whose contract or schema URL does not match the
receipt. The packaged `otel_federated_trace.sh` wrapper exports without
correlation; run `synapse-fleet otel export --correlate` directly for a
correlated export, and validate it offline with the same validator.

## Phase 1 — sync and export

Run on the Fleet host after both dedicated hubs are reachable:

```bash
bash /opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/otel_federated_trace.sh export \
  --fleet-config /etc/synapse-fleet/cross-hub-otel.json \
  --state-dir /var/lib/synapse-fleet/cross-hub-otel \
  --collector-endpoint http://127.0.0.1:4318 \
  --receipt /var/lib/synapse-cross-hub-evidence/otel-export-receipt.json \
  --hub hub-a \
  --hub hub-b \
  --service-name synapse-cross-hub-federation \
  --attribute-profile structural \
  --max-status-age 120 \
  --max-clock-skew 2 \
  --otel-timeout 10
```

The receipt path must not exist. The command runs one real configured Fleet
cycle, verifies the selected state, pushes one SDK-independent projection
through Core's exporter, writes the receipt new-only, and then verifies the
receipt against the exact requested hub set and a non-zero federation-link
count.

Record the exact Fleet and Core versions, package and script commit, config
SHA-256, hub startup records, command output, service name, collector endpoint,
attribute profile, receipt SHA-256, and receipt mode. Do not publish the Fleet
configuration or token files with the evidence package.

## Collector-side raw capture

Retain the exact request body accepted at `/v1/traces`, before decoding or
backend transformation, for example as:

```text
/var/lib/synapse-cross-hub-evidence/collector-request.pb
```

The file must be regular, final-non-symlink, non-empty, at most 64 MiB, and
mode `0600`. Record its creation time, collector process identity, listening
endpoint, transfer path, byte count, and SHA-256 on the collector host. Transfer
the raw request and export receipt over an authenticated encrypted channel to
an owner-only directory on the offline verifier, then compare both hashes.

A decoded file-exporter record, debug log, screenshot, packet summary, or
Grafana/Jaeger query result is not a substitute for the raw
`ExportTraceServiceRequest` bytes. Those secondary artefacts may be retained in
addition to the protocol capture.

## Phase 2 — offline verification

Run with no hub, Fleet, collector, Grafana, or Jaeger network access. Supply the
interpreter in which Fleet was installed with its `otel` extra:

```bash
bash /opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/otel_federated_trace.sh offline \
  --receipt ./evidence/otel-export-receipt.json \
  --collector-capture ./evidence/collector-request.pb \
  --host-label collector-chassis-record-03 \
  --clock-skew hub-a=+0.012 \
  --clock-skew hub-b=-0.004 \
  --skew-warn-seconds 2 \
  --python-bin /opt/synapse-fleet/.venv/bin/python \
  --out ./evidence/otel-offline-verdict.json
```

The output must not exist. The verifier parses the official OTLP protobuf,
reconstructs Core's complete SDK-independent projection, requires exact receipt
counts and service identity, checks every parent and link reference against the
full batch, enforces the receipt's attribute profile at the decoded protobuf
boundary, recomputes both the projection and span-identity digests, and records
one finite offline clock measurement per receipt hub. Publication uses a new
mode-`0600` file with file and directory fsync.

Inspect and hash the retained artefacts without modifying them:

```bash
python3 -m json.tool ./evidence/otel-export-receipt.json
python3 -m json.tool ./evidence/otel-offline-verdict.json
stat -c '%a %s %n' ./evidence/*
sha256sum ./evidence/*
```

The verdict intentionally records:

```text
collector_protocol_capture_bound=true
federated_trace_proven=true
attribute_profile=structural
sensitive_attributes_allowed=false
physical_host_separation_proven=false
collector_visualisation_proven=false
```

## Backend view evidence

For the physical cross-hub capture, route the accepted batch onward to the chosen
Grafana Tempo or Jaeger deployment. Query the exact
`service.name=synapse-cross-hub-federation`, open both task traces, and show the
cross-hub `federation:dependency` or other recorded basis on the linked event.
Retain the backend version and configuration, query, trace ids, UTC timestamp,
screen capture or exported view, and hashes beside the protocol artefacts.

The offline verifier does not parse or attest a backend screenshot or query
response. Until an independently reviewed backend-view artefact is added,
`collector_visualisation_proven=false` remains mandatory even when the operator
saw the trace on screen.

## Failure semantics

The export returns non-zero and publishes no positive receipt when any of the
following applies:

- the Fleet configuration, licence, token source, trust input, sync transport,
  or bounded drain fails;
- the selected state directory is absent, symlinked, locked, stale, pruned,
  corrupt, cursor-mismatched, not caught up, or carries a failure streak;
- fewer than two peer journals exist, the requested hubs repeat, a hub label is
  unsafe, or no recorded cross-hub link exists;
- any peer lacks finite clock evidence or exceeds the selected skew bound;
- the graph exceeds its node ceiling, the endpoint is unsafe, the service name
  is blank, the attribute profile is outside the exact bounded set, the
  collector rejects the batch, or Core reports a short export;
  or
- the receipt target exists, becomes occupied, or cannot be persisted.

The receipt writer validates semantic evidence before creating a file. Schema
versions must be supported integers; booleans and floating-point equivalents
are refused. Hub identifiers must be non-blank strings, unique and sorted.
Counts, sequence ranges, timestamps and the collector traces endpoint must
agree. The reader applies the same invariants and verifies the canonical
SHA-256. Legacy schema-one receipts imply the diagnostic attribute profile.
Receipts before schema three cannot name a correlation contract.

The offline phase returns non-zero and publishes no verdict when the receipt or
capture is unsafe, malformed, mismatched, duplicate-attributed, unresolved,
violates the receipt's structural privacy profile,
over-sized, not mode `0600`, or changes while read; a clock measurement is
missing, repeated, unexpected, or non-finite; the interpreter lacks Fleet's
`otel` dependencies; the host label is blank; or the output path is occupied.

## Current evidence status

Automated acceptance starts two real Core hub subprocesses with separate event
stores, records a cross-hub dependency, syncs both through the packaged Fleet
binary, sends actual OTLP protobuf through Core's exporter to a loopback HTTP
receiver, proves the default protobuf omits all four sensitive keys, proves an
explicit diagnostic export includes its populated fields, and binds the
receiver's raw bytes offline. This is single-workstation
implementation evidence, but it is **not** the final cross-hub physical or backend-view
demonstration.

Closing scenario (4) still requires one captured physical hub-A and hub-B to
Fleet-host to collector-host run, followed by offline verification and an
independently retained Grafana/Jaeger view with the custody, clock, process,
version, command, configuration, query, and hash records listed above. Until
that evidence exists, describe the scenario as implemented and locally
replayed—not as physically demonstrated or visualised.
