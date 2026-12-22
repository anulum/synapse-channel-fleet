<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — news fragment
-->

**The documentation of every release stays online.** `docs.yml` builds the pages of a
published release from its tag, audits them and keeps them on the `gh-pages` branch;
the site shows them under `/releases/` with a menu to change the version. A stored
release never changes. The job that writes the branch installs and builds nothing, and
a release run asks for its own documentation.
