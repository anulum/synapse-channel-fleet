<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — deployment trust boundaries and residual risks
-->

# Fleet threat model

Fleet follows configured Core hubs, retains their public journal views,
and forwards requests to the hubs that own claims and resource pools.
This model covers the Fleet daemon, its operator CLI, the retained
records, private package delivery, and optional telemetry export.

## Assets and trust boundaries

- **Operator to local process.** The service account controls Fleet
  configuration, the state directory, peer trust files, and the
  credentials supplied to the process. A separate licence verifier key
  authenticates the named-licensee licence.
- **Local process to peer.** A Fleet process connects to configured Core
  hubs. Each hub controls its own authoritative journal and grants.
  A mirrored view serves observation and reconciliation. A claim or
  spend operation remains under the authority of its configured owner.
- **Peer data to durable state.** Network responses cross into journals,
  checkpoints, caches and status files. Cursor position, segment ancestry
  and ownership carry different guarantees from a peer's reported health.
- **Fleet to collector.** An operator chooses an OTLP endpoint and the
  attribute profile. The collector and anyone who can read its storage
  can observe the exported fields and correlation data.
- **Build to licensed deployment.** The signing key, distribution service
  and operator-pinned verification key bind a delivered wheel to its
  approved build. The package requires the admitted Core release.

## Threats and controls

| Threat | Fleet control and operator responsibility |
| --- | --- |
| Peer impersonation or intercepted credentials | Pin trust for each followed hub and use TLS across hosts. Pinned connections refuse plaintext. Configure client certificate and key material as a pair where the deployment uses mTLS. Rotate pins and revoke old peer trust through the deployment's trust files. See [peer credentials](fleet-configuration.md). |
| A peer or caller exceeds its grant | Fleet verifies configured peer identity, namespace grants, expiry and revocation, then asks the owning Core hub for the verdict. Transport failure or an invalid response leaves the request refused or unresolved. See [lease-correct claim forwarding](claim-forwarding.md). |
| File replacement, journal corruption or replay | Fleet verifies supported files and directory ownership before consuming credentials or state. Journal segments and checkpoints bind retained sequence and ancestry. Preserve the remaining journal and inspect a refusal before choosing the documented recovery operation. See [journal integrity and recovery](journal-recovery.md) and [retention](journal-retention.md). |
| A slow, unavailable or misbehaving peer blocks progress | Per-peer work limits and bounded drains limit the effect of contention. Health records and cursors expose partial progress. During a partition, treat retained observations as stale until the peer can be checked again. See [bounded drains](sync-scheduling.md) and the [partition drill](cross-hub-partition-drill.md). |
| Telemetry discloses details across an administrative boundary | The structural attribute profile projects a bounded field set. Diagnostic exports expose more detail. Restrict collector access, choose the profile for the destination, and retain the export receipt. See [federated trace export](cross-hub-otel-federated-trace.md). |
| A modified package or incompatible Core is deployed | Verify delivery digests and any signed provenance with the operator-pinned key. Fleet checks the required Core release and compatibility contract. See the [private supply-chain contract](ci-supply-chain.md) and [Core compatibility](core-compatibility.md). |

## Residual risks

A compromised service account, host administrator, signing key, hub owner
or trusted collector can act within its authority. TLS and signed receipts
prove identities and bind recorded data. A trusted peer can still provide
misleading data, delay progress or withhold events. Fleet depends on the
operator to isolate service accounts, protect keys and backups, monitor
staleness, and validate independent records where the decision requires it.

Report a suspected vulnerability privately to
`protoscience@anulum.li` with `[SECURITY]` in the subject.
