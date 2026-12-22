<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — news fragment
-->

**The CI Semgrep lock carries wcmatch 13.0.1.** An advisory of 2026-12-22
(GHSA-5fhc-4v76-7q52) covers every version before 13.0.0: a long path can keep a
pattern with several `**` busy for seconds. Semgrep uses the package in CI to choose the
files it reads. Fleet itself never used it.
