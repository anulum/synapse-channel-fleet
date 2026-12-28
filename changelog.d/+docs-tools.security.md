<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — news fragment
-->

**The tools that build and check the documentation leave releases with published
advisories.** MkDocs Material 9.8.3 repairs its privacy plugin (GHSA-pfj4-xpx6-c23w,
GHSA-pcq3-h289-56q2), which this site does not use. The Markdown linter takes
markdown-it 15.2.2 and linkify-it 6.1.3, because crafted text could keep the older ones
busy for seconds (GHSA-fr4w-pm8g-6jv6, GHSA-x9jh-v8j6-qjhm, GHSA-jjvp-r8pp-c49x). It
also takes re2js 2.13.1, because a crafted pattern could exhaust the stack or keep the
compiler of the older one busy. Fleet itself contains none of them.
