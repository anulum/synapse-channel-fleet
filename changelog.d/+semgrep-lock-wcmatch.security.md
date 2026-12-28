<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — news fragment
-->

**The CI Semgrep lock carries wcmatch 13.0.2, starlette 1.11.2, python-multipart 0.0.37
and python-dotenv 1.2.5.** An advisory of 2026-12-22 (GHSA-5fhc-4v76-7q52) covers every wcmatch before
13.0.0: a long path can keep a pattern with several `**` busy for seconds. A second one
(GHSA-h4vr-vm2g-mqw3) covers 13.0.1 and earlier. Semgrep uses the package in CI to choose
the files it reads. The advisories of starlette and python-multipart stand only in their
own repositories and concern Semgrep's MCP server, which CI never starts. The one of
python-dotenv (GHSA-3f4c-pq79-c39p) concerns a command that nothing here calls. Fleet
itself never used any of the four.
