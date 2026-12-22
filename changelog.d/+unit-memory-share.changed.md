<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — news fragment
-->

**Both systemd units take their memory limits from the host.** They now hold the
daemon to 20 % (slowed) and 25 % (stopped) of the installed memory instead of
384 MB and 512 MB, and no longer set a processor quota. A fixed size could stop
a daemon with a large journal on a host with memory to spare. A drop-in with
limits of your own stays in force.
