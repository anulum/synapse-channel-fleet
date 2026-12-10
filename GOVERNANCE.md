<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — who decides and how
-->

# Governance

SYNAPSE CHANNEL FLEET is proprietary software of ANULUM Institute.

## Ownership

Miroslav Šotek is the sole rights holder. The rights holder decides the
product's licence, its licensees and its releases. The licence decision is
recorded, and [LICENSE](LICENSE) cites it by digest.

## Maintainers

ANULUM's maintainers and the seats they authorise do the day-to-day work:
design, implementation, review and private delivery.
[`.github/CODEOWNERS`](.github/CODEOWNERS) names the owner of every path.
The [maintainer record](MAINTAINERS.md) covers contacts and approval continuity.

## Decisions

- **Changes:** every change has an independent review before it lands on
  `main`; [CONTRIBUTING.md](CONTRIBUTING.md) gives the process.
- **Compatibility with the core:** Fleet consumes the SYNAPSE CHANNEL wire
  types and federation logic and never redefines them. A change to the core
  pin follows [the Core compatibility contract](docs/core-compatibility.md).
- **Releases:** a release is a private delivery to licensees under their
  agreement. Fleet is never published to a public package index.
- **Security:** vulnerabilities are handled as [SECURITY.md](SECURITY.md)
  describes.
