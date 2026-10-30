# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict packaged Core compatibility contract
"""Load and verify Fleet's product, test-window, and evidence Core contract."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from importlib import resources
from typing import Any

SCHEMA_VERSION = "synapse-fleet.core-compatibility.v2"
_SEMVER = re.compile(r"\d+\.\d+\.\d+")
_IDENTIFIER = re.compile(r"[a-z][a-z0-9-]*")
_MODULE = re.compile(r"synapse_channel(?:\.[A-Za-z_][A-Za-z0-9_]*)+")
_SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_HEX_40 = re.compile(r"[0-9a-f]{40}")
_HEX_64 = re.compile(r"[0-9a-f]{64}")


class CoreCompatibilityError(ValueError):
    """The packaged compatibility contract or installed Core is inconsistent."""


@dataclass(frozen=True)
class CompatibilityWindow:
    """Current product Core and the diagnostic previous release."""

    current: str
    n_minus_1: str


@dataclass(frozen=True)
class WireVersions:
    """Core wire and persisted-store versions Fleet currently consumes."""

    hub_protocol: int
    federation_store: int


@dataclass(frozen=True)
class ConsumedModule:
    """One Core module and its statically imported public symbols."""

    module: str
    symbols: tuple[str, ...]


@dataclass(frozen=True)
class EvidenceProfile:
    """Immutable historical evidence bound to one exact Fleet/Core pair."""

    profile_id: str
    scenario: str
    fleet_commit: str
    fleet_version: str
    core_version: str
    wheel_sha256: str


@dataclass(frozen=True)
class CapabilitySupport:
    """One explicit Core/Fleet product-boundary verdict."""

    capability_id: str
    owner: str
    mode: str
    status: str
    surfaces: tuple[str, ...]
    promotion_gate: str
    released_core_version: str | None
    required_core_symbols: tuple[ConsumedModule, ...]


@dataclass(frozen=True)
class CoreCompatibility:
    """Fleet's complete packaged compatibility contract."""

    schema_version: str
    fleet_version: str
    product_core_version: str
    product_requirement: str
    test_window: CompatibilityWindow
    wire_versions: WireVersions
    required_features: tuple[str, ...]
    consumed_modules: tuple[ConsumedModule, ...]
    capability_support: tuple[CapabilitySupport, ...]
    evidence_profiles: tuple[EvidenceProfile, ...]

    def consumed_symbol_map(self) -> dict[str, tuple[str, ...]]:
        """Return the consumed Core import inventory keyed by module."""
        return {item.module: item.symbols for item in self.consumed_modules}


def _reject_constant(value: str) -> None:
    raise CoreCompatibilityError(f"non-finite JSON constant {value!r} is not permitted")


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CoreCompatibilityError(f"duplicate compatibility field {key!r}")
        result[key] = value
    return result


def _object(value: object, *, field: str, keys: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise CoreCompatibilityError(f"{field} must be an object")
    actual = set(value)
    if actual != keys:
        raise CoreCompatibilityError(
            f"{field} fields must be exactly {sorted(keys)!r}; got {sorted(actual)!r}"
        )
    return value


def _string(value: object, *, field: str, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str) or not value:
        raise CoreCompatibilityError(f"{field} must be a non-empty string")
    if pattern is not None and pattern.fullmatch(value) is None:
        raise CoreCompatibilityError(f"{field} has an invalid value")
    return value


def _positive_int(value: object, *, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise CoreCompatibilityError(f"{field} must be a positive integer")
    return value


def _unique_strings(
    value: object, *, field: str, pattern: re.Pattern[str], canonical: bool = True
) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise CoreCompatibilityError(f"{field} must be an array")
    items = tuple(_string(item, field=field, pattern=pattern) for item in value)
    if len(set(items)) != len(items):
        raise CoreCompatibilityError(f"{field} must not contain duplicates")
    if canonical and items != tuple(sorted(items)):
        raise CoreCompatibilityError(f"{field} must use canonical sorted order")
    return items


def _parse_symbol_map(
    value: object,
    *,
    field: str,
    allow_empty: bool = False,
) -> tuple[ConsumedModule, ...]:
    if not isinstance(value, dict) or (not value and not allow_empty):
        qualifier = "an object" if allow_empty else "a non-empty object"
        raise CoreCompatibilityError(f"{field} must be {qualifier}")
    modules: list[ConsumedModule] = []
    for module, raw_symbols in value.items():
        checked_module = _string(module, field=f"{field} module", pattern=_MODULE)
        symbols = _unique_strings(
            raw_symbols,
            field=f"{field}[{checked_module}]",
            pattern=_SYMBOL,
        )
        if not symbols:
            raise CoreCompatibilityError(f"{field} modules must name at least one symbol")
        modules.append(ConsumedModule(checked_module, symbols))
    if [item.module for item in modules] != sorted(item.module for item in modules):
        raise CoreCompatibilityError(f"{field} modules must use canonical sorted order")
    return tuple(modules)


def _semver_key(value: str) -> tuple[int, int, int]:
    major, minor, patch = value.split(".")
    return int(major), int(minor), int(patch)


def _parse_evidence_profiles(value: object, *, fleet_version: str) -> tuple[EvidenceProfile, ...]:
    """Parse immutable implementation receipts recorded at or before this Fleet version.

    A receipt keeps the Fleet version that produced it. A later Fleet release
    carries the receipt forward unchanged; a receipt newer than the manifest
    cannot describe this release and is refused.
    """
    if not isinstance(value, list) or not value:
        raise CoreCompatibilityError("evidence_profiles must be a non-empty array")
    profiles: list[EvidenceProfile] = []
    keys = {
        "profile_id",
        "scenario",
        "fleet_commit",
        "fleet_version",
        "core_version",
        "wheel_sha256",
    }
    for index, raw in enumerate(value):
        item = _object(raw, field=f"evidence_profiles[{index}]", keys=keys)
        profile = EvidenceProfile(
            profile_id=_string(item["profile_id"], field="profile_id", pattern=_IDENTIFIER),
            scenario=_string(item["scenario"], field="scenario", pattern=_IDENTIFIER),
            fleet_commit=_string(item["fleet_commit"], field="fleet_commit", pattern=_HEX_40),
            fleet_version=_string(item["fleet_version"], field="fleet_version", pattern=_SEMVER),
            core_version=_string(item["core_version"], field="core_version", pattern=_SEMVER),
            wheel_sha256=_string(item["wheel_sha256"], field="wheel_sha256", pattern=_HEX_64),
        )
        if _semver_key(profile.fleet_version) > _semver_key(fleet_version):
            raise CoreCompatibilityError("evidence profile Fleet version newer than the manifest")
        profiles.append(profile)
    if len({profile.profile_id for profile in profiles}) != len(profiles):
        raise CoreCompatibilityError("evidence profile ids must be unique")
    return tuple(profiles)


def _parse_capability_support(
    value: object,
    *,
    product_core_version: str,
) -> tuple[CapabilitySupport, ...]:
    if not isinstance(value, list) or not value:
        raise CoreCompatibilityError("capability_support must be a non-empty array")
    result: list[CapabilitySupport] = []
    keys = {
        "capability_id",
        "owner",
        "mode",
        "status",
        "surfaces",
        "promotion_gate",
        "released_core_version",
        "required_core_symbols",
    }
    for index, raw in enumerate(value):
        item = _object(raw, field=f"capability_support[{index}]", keys=keys)
        owner = _string(item["owner"], field="capability owner")
        mode = _string(item["mode"], field="capability mode")
        status = _string(item["status"], field="capability status")
        if owner not in {"core", "fleet", "shared"}:
            raise CoreCompatibilityError("capability owner is unsupported")
        if mode not in {"consume", "operate", "preserve"}:
            raise CoreCompatibilityError("capability mode is unsupported")
        if status not in {"supported", "core-owned", "pending-core-release"}:
            raise CoreCompatibilityError("capability status is unsupported")
        promotion_gate = _string(item["promotion_gate"], field="capability promotion gate")
        if promotion_gate not in {"core-ownership", "fleet-source", "installed-core"}:
            raise CoreCompatibilityError("capability promotion gate is unsupported")
        released_raw = item["released_core_version"]
        released_core_version = (
            None
            if released_raw is None
            else _string(
                released_raw,
                field="capability released_core_version",
                pattern=_SEMVER,
            )
        )
        required_core_symbols = _parse_symbol_map(
            item["required_core_symbols"],
            field="capability required_core_symbols",
            allow_empty=True,
        )
        surfaces = _unique_strings(
            item["surfaces"], field="capability surfaces", pattern=_IDENTIFIER
        )
        if not surfaces:
            raise CoreCompatibilityError("capability surfaces must not be empty")
        capability = CapabilitySupport(
            capability_id=_string(
                item["capability_id"], field="capability_id", pattern=_IDENTIFIER
            ),
            owner=owner,
            mode=mode,
            status=status,
            surfaces=surfaces,
            promotion_gate=promotion_gate,
            released_core_version=released_core_version,
            required_core_symbols=required_core_symbols,
        )
        if promotion_gate == "fleet-source":
            if owner != "fleet" or status != "supported":
                raise CoreCompatibilityError(
                    "fleet-source capabilities must be Fleet-owned and supported"
                )
            if released_core_version is not None or required_core_symbols:
                raise CoreCompatibilityError(
                    "fleet-source capabilities must not assert Core release evidence"
                )
        elif promotion_gate == "core-ownership":
            if owner != "core" or status != "core-owned":
                raise CoreCompatibilityError(
                    "core-ownership capabilities must be Core-owned and core-owned"
                )
            if released_core_version is not None or required_core_symbols:
                raise CoreCompatibilityError(
                    "core-ownership capabilities must not assert Fleet support evidence"
                )
        else:
            if owner not in {"core", "shared"}:
                raise CoreCompatibilityError(
                    "installed-core capabilities must be Core-owned or shared"
                )
            if status not in {"supported", "pending-core-release"}:
                raise CoreCompatibilityError(
                    "installed-core capabilities require a supported or pending status"
                )
            if not required_core_symbols:
                raise CoreCompatibilityError(
                    "installed-core capabilities must declare required Core symbols"
                )
            if status == "pending-core-release" and released_core_version is not None:
                raise CoreCompatibilityError(
                    "pending Core capabilities must not assert a released Core version"
                )
            if status == "supported" and released_core_version != product_core_version:
                raise CoreCompatibilityError(
                    "supported Core capabilities must bind to the exact product Core version"
                )
        result.append(capability)
    ids = [item.capability_id for item in result]
    if ids != sorted(ids) or len(ids) != len(set(ids)):
        raise CoreCompatibilityError("capability_support ids must be unique and canonically sorted")
    return tuple(result)


def parse_core_compatibility(text: str) -> CoreCompatibility:
    """Parse one strict compatibility manifest.

    Parameters
    ----------
    text : str
        UTF-8 JSON compatibility manifest.

    Returns
    -------
    CoreCompatibility
        Immutable validated contract.

    Raises
    ------
    CoreCompatibilityError
        If JSON, schema, types, ordering, or cross-field invariants are invalid.
    """
    try:
        raw = json.loads(text, object_pairs_hook=_strict_object, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise CoreCompatibilityError("compatibility manifest is not valid JSON") from exc
    root = _object(
        raw,
        field="compatibility manifest",
        keys={
            "schema_version",
            "fleet_version",
            "product_core",
            "test_window",
            "wire_versions",
            "required_features",
            "consumed_symbols",
            "capability_support",
            "evidence_profiles",
        },
    )
    schema = _string(root["schema_version"], field="schema_version")
    if schema != SCHEMA_VERSION:
        raise CoreCompatibilityError(f"unsupported compatibility schema {schema!r}")
    fleet_version = _string(root["fleet_version"], field="fleet_version", pattern=_SEMVER)

    product = _object(root["product_core"], field="product_core", keys={"requirement", "version"})
    product_version = _string(product["version"], field="product_core.version", pattern=_SEMVER)
    product_requirement = _string(product["requirement"], field="product_core.requirement")
    if product_requirement != f"synapse-channel=={product_version}":
        raise CoreCompatibilityError("product Core requirement must be one exact version pin")

    window_raw = _object(root["test_window"], field="test_window", keys={"current", "n_minus_1"})
    window = CompatibilityWindow(
        current=_string(window_raw["current"], field="test_window.current", pattern=_SEMVER),
        n_minus_1=_string(window_raw["n_minus_1"], field="test_window.n_minus_1", pattern=_SEMVER),
    )
    if window.current != product_version or window.n_minus_1 == window.current:
        raise CoreCompatibilityError("test window must contain the product Core and one prior Core")

    wire_raw = _object(
        root["wire_versions"],
        field="wire_versions",
        keys={"hub_protocol", "federation_store"},
    )
    wire = WireVersions(
        hub_protocol=_positive_int(wire_raw["hub_protocol"], field="hub_protocol"),
        federation_store=_positive_int(wire_raw["federation_store"], field="federation_store"),
    )
    features = _unique_strings(
        root["required_features"], field="required_features", pattern=_IDENTIFIER
    )
    if not features:
        raise CoreCompatibilityError("required_features must not be empty")

    return CoreCompatibility(
        schema_version=schema,
        fleet_version=fleet_version,
        product_core_version=product_version,
        product_requirement=product_requirement,
        test_window=window,
        wire_versions=wire,
        required_features=features,
        consumed_modules=_parse_symbol_map(root["consumed_symbols"], field="consumed_symbols"),
        capability_support=_parse_capability_support(
            root["capability_support"],
            product_core_version=product_version,
        ),
        evidence_profiles=_parse_evidence_profiles(
            root["evidence_profiles"], fleet_version=fleet_version
        ),
    )


def load_core_compatibility() -> CoreCompatibility:
    """Load the packaged Fleet/Core compatibility manifest."""
    manifest = resources.files("synapse_fleet").joinpath("core_compatibility.json")
    return parse_core_compatibility(manifest.read_text(encoding="utf-8"))
