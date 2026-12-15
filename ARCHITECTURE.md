<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Architecture

SYNAPSE CHANNEL Fleet runs the federation primitives of the open-source
SYNAPSE CHANNEL core as durable, operated services across machines. This page
describes the boundary with Core, the subsystems, the path of one poll and the
invariants the code holds. The [module map](docs/ARCHITECTURE.md) places every
module in its subsystem, and the [threat model](docs/THREAT_MODEL.md) describes
the deployment trust boundaries.

## Boundary with Core

Core owns the wire protocol, the federation gate, the multihub follower, claim
forwarding and the public journal semantics. Fleet imports them and never
redefines them: interoperability stays in the open-source core, and Fleet
adds persistence, credentials, scheduling, licence admission and operator
views around them. Fleet builds against one exact Core release, recorded with
its digest in the packaged
[Core compatibility contract](docs/core-compatibility.md), and its own
binary, `synapse-fleet`, leaves the Core `synapse` command untouched.
[ADR 0001](docs/adr/0001-repository-boundary.md) records this boundary.

## Subsystems

- **Command line.** `synapse-fleet` and one module per command group.
- **Configuration, credentials and licence.** Strict decoding of the versioned
  configuration and trust documents, bearer tokens read just in time from
  owner-only files, pinned TLS, and offline verification of the signed licence
  before any credential is read or socket opened.
- **Sync service.** The follower loop as a daemon: a scheduler runs due peers
  concurrently under one ceiling, each drain is bounded by pages, events and
  elapsed time, and a changed trust or token generation rebuilds the peer's
  transport before it is used.
- **Peer journal.** One mirror per peer: checksum-chained immutable segments,
  an active suffix, a cursor, checkpoints, retention plans and Merkle
  commitments compatible with Core.
- **Read-only operations.** `doctor`, `health`, `observed`, `ops`, `incident`
  and `maintenance` read the mirror, the status snapshot and live probes, and
  change nothing.
- **Work across hubs.** Claim forwarding, attachment transfer and pool spending
  ask the owning hub and accept only a verified answer.
- **Telemetry.** OpenTelemetry records from verified multi-hub mirrors under a
  bounded privacy profile.
- **Windows platform.** Native NT handles and locks that keep the POSIX
  guarantees on Windows.

## One poll

1. The scheduler selects a due peer and builds its transport from the current
   trust and token generations; an invalid generation denies the poll.
2. Core's follower fetches one page of events from the peer hub.
3. Fleet validates the whole page before any write.
4. The events are appended to the peer's active journal, which is fsynced.
5. Only then is the owner-only cursor replaced; a cursor never leads durable
   data.
6. The status snapshot is replaced atomically after the cycle, with the
   negotiated wire versions and clock skew.

A failed poll does not move the cursor, and the peer backs off without
blocking the other peers.

## Invariants

- **Fail closed.** Undecodable configuration, an unverified licence, an
  invalid trust generation, a malformed page or an unverifiable verdict stops
  the operation; nothing falls back to a cached allow.
- **One writer.** The daemon holds one kernel-backed writer lease for its state
  root; a second writer, a replaced root path or a detached root cannot write.
- **Evidence is verified, never trusted.** Startup refuses a journal whose
  verified tail differs from the cursor; checkpoints, retention and audit
  receipts are checked against the segment chain they claim.
- **No secret in a document or an argument.** Bearer values are read from
  owner-only files just in time and redacted from status and findings.
- **Observation is advisory.** State rendered from a peer's mirror is tagged
  with its hub and never acts as local authority.
