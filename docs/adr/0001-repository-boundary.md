<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# ADR 0001: Repository boundary between Fleet and Core

- **Status:** accepted
- **Date:** 2026-12-15 (records the boundary Fleet was built on)

## Context

SYNAPSE CHANNEL is an open-source coordination bus under AGPL-3.0-or-later.
Its federation primitives (the multihub follower, claim forwarding, the
deny-by-default federation gate with mTLS and Ed25519, and the wire protocol)
are needed by every deployment that spans machines. Operating them across a
fleet also needs durable mirrors, per-peer credentials and trust, licence
admission, scheduling and diagnosis, which are the commercial product.

## Decision

1. Fleet is a separate repository and a separate distribution,
   `synapse-channel-fleet`, licensed only to named licensees under the SYNAPSE
   Enterprise Licence Agreement. That licence is the recorded decision of the
   sole rights holder, cited by digest in `LICENSE`, `REUSE.toml` and `NOTICE`.
2. Fleet consumes Core and never redefines it. Wire types, federation logic
   and the public journal semantics stay in Core, so any deployment
   interoperates with the open-source bus. Fleet adds services and operator
   surfaces around them.
3. Fleet depends on one exact Core release, recorded with its wheel digest in
   the packaged Core compatibility contract, and admits a new Core release
   only by updating that contract, its pins and its tests together.
4. Fleet ships its own binary, `synapse-fleet`; the Core `synapse` command
   surface is untouched.
5. The repository is public to read and proprietary. Publishing the source
   grants no rights; the licence boundary check keeps workflows from
   publishing the package.

## Consequences

- A Core change Fleet needs lands in Core first, under Core's licence and
  review, and reaches Fleet through a Core admission.
- Fleet cannot drift from the wire protocol, because it has no copy of it;
  the compatibility tests check the exact installed Core against the contract.
- Contributions to Fleet come only from authorised maintainers and licensees
  whose agreement allows it, as `CONTRIBUTING.md` states.
