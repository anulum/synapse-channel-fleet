<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — news fragment
-->

**A wire version of 0 or below is no longer recorded as the version of a peer.**
Versions count from one. The status file of the sync daemon now treats such a number
like any other malformed one, and `synapse-fleet health` counts the peer among those
whose wire version was not observed.
