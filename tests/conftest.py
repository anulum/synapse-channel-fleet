# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — test collection boundary
"""Keep tests that need the tools environment out of the package test run.

``test_owner_mark_licences.py`` imports the REUSE library, which only the tools
lock installs. The package job does not collect it. The licence job, which
installs the tools lock, runs it by path, and the CI contract requires that.
"""

collect_ignore = ["test_owner_mark_licences.py"]
