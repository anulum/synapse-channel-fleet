# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real package-root public API checks
"""Exercise the installed-Core package facade without replacement doubles."""

import inspect
import re
from pathlib import Path

import pytest

import synapse_fleet

_ROOT = Path(__file__).resolve().parents[1]
_PUBLIC_API = _ROOT / "docs" / "public-api.md"
_DOCUMENTED_NAME = re.compile(r"^\| `([^`]+)` \|", re.MULTILINE)


def test_documented_package_root_exports_load_from_real_modules() -> None:
    for name in synapse_fleet.__all__:
        value = getattr(synapse_fleet, name)
        assert value is not None
        assert name in dir(synapse_fleet)


def test_public_api_register_exactly_covers_runtime_facade() -> None:
    # The register stands before the first section; a later table may list commands.
    register = _PUBLIC_API.read_text(encoding="utf-8").partition("\n## ")[0]
    documented = _DOCUMENTED_NAME.findall(register)

    assert sorted(documented) == sorted(synapse_fleet.__all__)
    for name in synapse_fleet.__all__:
        if name == "__version__":
            continue
        assert inspect.getdoc(getattr(synapse_fleet, name))


def test_unknown_package_root_export_is_rejected() -> None:
    with pytest.raises(AttributeError, match="has no attribute"):
        _ = synapse_fleet.not_a_fleet_export
