# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — installed Core compatibility verification
"""Compare the packaged Core contract with one installed environment."""

from __future__ import annotations

from importlib import import_module
from importlib.metadata import PackageNotFoundError, distribution, requires, version
from pathlib import Path

from synapse_fleet.core_compatibility import (
    ConsumedModule,
    CoreCompatibility,
    CoreCompatibilityError,
    load_core_compatibility,
)


def _installed_core_version(contract: CoreCompatibility) -> str:
    try:
        installed_fleet = version("synapse-channel-fleet")
        installed_core = version("synapse-channel")
        fleet_requirements = requires("synapse-channel-fleet") or []
    except PackageNotFoundError as exc:
        raise CoreCompatibilityError("Fleet and Core distributions must both be installed") from exc
    if installed_fleet != contract.fleet_version:
        raise CoreCompatibilityError(
            "installed Fleet version disagrees with compatibility manifest"
        )
    base_core = [item for item in fleet_requirements if item.startswith("synapse-channel==")]
    if base_core != [contract.product_requirement]:
        raise CoreCompatibilityError(
            "installed Fleet metadata has no single exact product Core pin"
        )
    return installed_core


def _validate_imported_core_provenance(installed_core_version: str) -> None:
    """Bind imported Core code to the distribution selected by metadata."""
    core_package = import_module("synapse_channel")
    imported_version = getattr(core_package, "__version__", None)
    if imported_version != installed_core_version:
        raise CoreCompatibilityError("imported Core version disagrees with installed distribution")

    imported_file = getattr(core_package, "__file__", None)
    if not isinstance(imported_file, str):
        raise CoreCompatibilityError("imported Core package has no verifiable source path")
    try:
        expected_file = distribution("synapse-channel").locate_file("synapse_channel/__init__.py")
        imported_path = Path(imported_file).resolve(strict=True)
        expected_path = Path(str(expected_file)).resolve(strict=True)
    except (FileNotFoundError, PackageNotFoundError, RuntimeError, OSError) as exc:
        raise CoreCompatibilityError(
            "installed Core package provenance could not be verified"
        ) from exc
    if imported_path != expected_path:
        raise CoreCompatibilityError(
            "imported Core package does not come from installed distribution"
        )


def _validate_symbol_inventory(
    inventory: tuple[ConsumedModule, ...],
    *,
    capability_id: str | None = None,
) -> None:
    for consumed in inventory:
        try:
            module = import_module(consumed.module)
        except ModuleNotFoundError as exc:
            context = (
                f"promoted capability {capability_id!r}"
                if capability_id is not None
                else "installed Core"
            )
            raise CoreCompatibilityError(
                f"{context} lacks required Core module {consumed.module!r}"
            ) from exc
        missing = [symbol for symbol in consumed.symbols if not hasattr(module, symbol)]
        if missing:
            context = (
                f"promoted capability {capability_id!r}"
                if capability_id is not None
                else f"installed Core module {consumed.module!r}"
            )
            raise CoreCompatibilityError(f"{context} lacks symbols {missing!r}")


_SEAM_MODULES = {
    "WIRE_PROTOCOL_VERSION": "synapse_channel.core.protocol",
    "STORE_VERSION": "synapse_channel.core.federation_store",
}


def _version_key(value: str) -> tuple[int, int, int]:
    """Return the manifest-validated semantic version as an ordered tuple."""
    major, minor, patch = value.split(".")
    return int(major), int(minor), int(patch)


def _core_seam(name: str) -> int:
    """Return one of Core's version seams from the module that defines it.

    This validator inspects the installed Core itself, including the diagnostic N-1
    member, which predates ``synapse_channel.federation_api``. Every supported Core
    defines the seams in these modules, so they are read where they are defined.
    """
    return int(getattr(import_module(_SEAM_MODULES[name]), name))


def _validate_core_seams(
    contract: CoreCompatibility,
    *,
    installed_core_version: str,
    validate_product_imports: bool,
    exact_wire: bool,
) -> None:
    wire = _core_seam("WIRE_PROTOCOL_VERSION")
    if exact_wire:
        if wire != contract.wire_versions.hub_protocol:
            raise CoreCompatibilityError("installed Core hub wire version disagrees with manifest")
    elif wire > contract.wire_versions.hub_protocol:
        # The diagnostic N-1 member may predate the product's wire version: Core's
        # peers negotiate down to the older version. A newer wire is never N-1.
        raise CoreCompatibilityError("installed Core hub wire version disagrees with manifest")
    if _core_seam("STORE_VERSION") != contract.wire_versions.federation_store:
        raise CoreCompatibilityError(
            "installed Core federation-store version disagrees with manifest"
        )
    if validate_product_imports:
        _validate_symbol_inventory(contract.consumed_modules)
    for capability in contract.capability_support:
        released = capability.released_core_version
        if (
            capability.promotion_gate == "installed-core"
            and capability.status == "supported"
            and released is not None
            and _version_key(released) <= _version_key(installed_core_version)
        ):
            _validate_symbol_inventory(
                capability.required_core_symbols,
                capability_id=capability.capability_id,
            )


def validate_installed_core_compatibility(
    manifest: CoreCompatibility | None = None,
) -> CoreCompatibility:
    """Require the installed Core to be the exact product dependency.

    Parameters
    ----------
    manifest : CoreCompatibility | None, default=None
        Parsed contract, or the packaged contract when omitted.

    Returns
    -------
    CoreCompatibility
        The verified product contract.

    Raises
    ------
    CoreCompatibilityError
        If package metadata, version, wire contracts, or symbols disagree.
    """
    contract = load_core_compatibility() if manifest is None else manifest
    installed_core_version = _installed_core_version(contract)
    if installed_core_version != contract.product_core_version:
        raise CoreCompatibilityError("installed Core version disagrees with product requirement")
    _validate_imported_core_provenance(installed_core_version)
    _validate_core_seams(
        contract,
        installed_core_version=installed_core_version,
        validate_product_imports=True,
        exact_wire=True,
    )
    return contract


def validate_diagnostic_core_compatibility(
    manifest: CoreCompatibility | None = None,
) -> CoreCompatibility:
    """Require the installed Core to be the declared diagnostic N−1 release.

    This explicit CI-only boundary does not widen Fleet's product metadata pin.
    It verifies shared wire/store seams plus capabilities already released by
    the diagnostic Core version. Its hub wire version may be older than the
    product's, because Core peers negotiate down, but never newer. Fleet's
    complete production import inventory remains an exact-product gate because
    newer product modules need not exist in N−1.

    Parameters
    ----------
    manifest : CoreCompatibility | None, default=None
        Parsed contract, or the packaged contract when omitted.

    Returns
    -------
    CoreCompatibility
        The verified diagnostic contract.

    Raises
    ------
    CoreCompatibilityError
        If the environment is not exactly the declared N−1 diagnostic member.
    """
    contract = load_core_compatibility() if manifest is None else manifest
    installed_core_version = _installed_core_version(contract)
    if installed_core_version != contract.test_window.n_minus_1:
        raise CoreCompatibilityError("installed Core is not the diagnostic N-1 release")
    _validate_imported_core_provenance(installed_core_version)
    _validate_core_seams(
        contract,
        installed_core_version=installed_core_version,
        validate_product_imports=False,
        exact_wire=False,
    )
    return contract
