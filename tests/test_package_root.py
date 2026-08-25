# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real package-root public API checks
"""Exercise the installed-Core package facade without replacement doubles."""

import pytest

import synapse_fleet


def test_documented_package_root_exports_load_from_real_modules() -> None:
    for name in synapse_fleet.__all__:
        value = getattr(synapse_fleet, name)
        assert value is not None
        assert name in dir(synapse_fleet)


def test_unknown_package_root_export_is_rejected() -> None:
    with pytest.raises(AttributeError, match="has no attribute"):
        _ = synapse_fleet.not_a_fleet_export
