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
from importlib.metadata import PackageNotFoundError, requires, version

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


def _validate_core_seams(contract: CoreCompatibility) -> None:
    from synapse_channel.core.federation_store import STORE_VERSION
    from synapse_channel.core.protocol import WIRE_PROTOCOL_VERSION

    if WIRE_PROTOCOL_VERSION != contract.wire_versions.hub_protocol:
        raise CoreCompatibilityError("installed Core hub wire version disagrees with manifest")
    if STORE_VERSION != contract.wire_versions.federation_store:
        raise CoreCompatibilityError(
            "installed Core federation-store version disagrees with manifest"
        )
    _validate_symbol_inventory(contract.consumed_modules)
    for capability in contract.capability_support:
        if capability.promotion_gate == "installed-core" and capability.status == "supported":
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
    manifest : CoreCompatibility or None, optional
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
    if _installed_core_version(contract) != contract.product_core_version:
        raise CoreCompatibilityError("installed Core version disagrees with product requirement")
    _validate_core_seams(contract)
    return contract


def validate_diagnostic_core_compatibility(
    manifest: CoreCompatibility | None = None,
) -> CoreCompatibility:
    """Require the installed Core to be the declared diagnostic N−1 release.

    This explicit CI-only boundary does not widen Fleet's product metadata pin.

    Parameters
    ----------
    manifest : CoreCompatibility or None, optional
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
    if _installed_core_version(contract) != contract.test_window.n_minus_1:
        raise CoreCompatibilityError("installed Core is not the diagnostic N-1 release")
    _validate_core_seams(contract)
    return contract
