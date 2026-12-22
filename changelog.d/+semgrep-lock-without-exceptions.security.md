<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — news fragment
-->

**The six dependency-advisory exceptions for the CI Semgrep lock are gone.** Semgrep
still asks for versions of mcp and wcmatch with published advisories. Its lock now
carries the repaired versions, and pip-audit and OSV-Scanner read that lock like every
other. Fleet itself never used these versions.
