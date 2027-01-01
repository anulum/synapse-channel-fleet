<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — news fragment
-->

**A number with hundreds of digits no longer ends a command or the sync daemon.**
A whole number that no float can hold, in a journal, a status file, a peer's
answer or the configuration, is now treated like any other number that is not
finite. Before, it raised an `OverflowError`.
