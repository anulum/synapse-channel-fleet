<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — documentation index
-->
# SYNAPSE CHANNEL Fleet documentation

SYNAPSE CHANNEL Fleet runs the open-source core's federation primitives as
durable, operated services across machines. It is proprietary and **not open
source**. It is licensed to named licensees under the SYNAPSE Enterprise Licence
Agreement and distributed to licensees as signed wheels on GitHub releases,
never on public PyPI.

## Operating a fleet

- [Fleet configuration and peer credentials](fleet-configuration.md)
- [Fair scheduling and bounded drains](sync-scheduling.md)
- [Maintenance preview and recovery](maintenance.md)
- [A hub behind a TLS-terminating reverse proxy](nat-proxy-deployment.md)
- [Incident timeline](incident-timeline.md)

## Work across hubs

- [Lease-correct claim forwarding](claim-forwarding.md)
- [Attachment transfer between hubs](attachment-transfer.md)
- [Cross-hub validation](cross-hub-validation.md)
- [Cross-hub signed audit-equality demonstration](cross-hub-demo-evidence.md)
- [Cross-hub dependency unblock](cross-hub-dependency-unblock.md)
- [Cross-hub federated OpenTelemetry trace](cross-hub-otel-federated-trace.md)
- [Cross-hub fail-closed partition drill](cross-hub-partition-drill.md)

## Journals

- [Journal integrity and recovery](journal-recovery.md)
- [Bounded journal segments and explicit retention](journal-retention.md)

## Compatibility and API

- [Public Python API](public-api.md)
- [Core compatibility contract](core-compatibility.md)
- [Per-peer wire compatibility](wire-compatibility.md)

## Licence, access and supply chain

- [Offline Fleet licence verification](licence-verification.md)
- [Private-access ledger](private-access-ledger.md)
- [Fleet threat model](THREAT_MODEL.md)
- [CI and private supply-chain contract](ci-supply-chain.md)
