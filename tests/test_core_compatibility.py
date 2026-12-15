# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — packaged Core compatibility contract tests
"""Strict parsing, import inventory, metadata, and historical evidence tests."""

from __future__ import annotations

import ast
import json
import re
import sys
from collections.abc import Callable
from dataclasses import replace
from importlib import import_module
from importlib.metadata import PackageNotFoundError
from pathlib import Path
from types import SimpleNamespace
from typing import NamedTuple, cast

import pytest

from synapse_fleet import core_compatibility_runtime as runtime
from synapse_fleet.core_compatibility import (
    ConsumedModule,
    CoreCompatibilityError,
    load_core_compatibility,
    parse_core_compatibility,
)
from synapse_fleet.core_compatibility_runtime import (
    validate_diagnostic_core_compatibility,
    validate_installed_core_compatibility,
)

ROOT = Path(__file__).parents[1]
TYPED_FEDERATION_MODULES = frozenset(
    f"synapse_channel.federation_api.{name}"
    for name in (
        "attachments",
        "claims",
        "evidence",
        "health",
        "identity",
        "models",
        "peers",
        "protocol",
        "receipts",
        "records",
        "security",
        "spend",
    )
)
"""Core's twelve typed federation modules: the only static Core imports Fleet allows."""
MANIFEST = ROOT / "src/synapse_fleet/core_compatibility.json"
_CORE_MODULE_NAME = re.compile(r"synapse_channel(\.[A-Za-z_][A-Za-z0-9_]*)*")


class CoreImports(NamedTuple):
    """What the packaged Fleet sources import, or could import, from Core."""

    static: dict[str, tuple[str, ...]]
    """Statically imported Core module -> the symbols taken from it."""

    dynamic: dict[str, tuple[str, ...]]
    """Source path -> Core modules it names literally in an import call."""

    named: dict[str, tuple[str, ...]]
    """Source path -> Core module names it holds as strings outside an import call."""


def _payload() -> dict[str, object]:
    return cast(dict[str, object], json.loads(MANIFEST.read_text(encoding="utf-8")))


def _literal_call_argument(node: ast.expr) -> str | None:
    """Return a call argument when it is a string literal."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _dynamic_import_target(call: ast.Call) -> str | None:
    """Return the literal module passed to ``import_module`` or ``__import__``."""
    func = call.func
    if isinstance(func, ast.Attribute):
        called = func.attr
    elif isinstance(func, ast.Name):
        called = func.id
    else:
        return None
    if called not in {"import_module", "__import__"} or not call.args:
        return None
    return _literal_call_argument(call.args[0])


def _core_imports(root: Path) -> CoreImports:
    """Return every way the sources under ``root`` name a Core module.

    Static imports keep the symbol names the manifest compares. Dynamic imports
    are recorded by source path because a literal ``import_module`` call does
    not name the symbols it will load. A Core module name held as a string
    anywhere else (an import table, for one) is recorded by source path too:
    such a string can reach an import call through a variable, which the call
    scan cannot follow.
    """
    found: dict[str, set[str]] = {}
    dynamic: dict[str, set[str]] = {}
    named: dict[str, set[str]] = {}
    package = root / "src/synapse_fleet"
    for path in sorted(package.glob("*.py")):
        relative = path.relative_to(root).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        nodes = list(ast.walk(tree))
        in_import_call = {
            id(node.args[0])
            for node in nodes
            if isinstance(node, ast.Call) and _dynamic_import_target(node) is not None
        }
        for node in nodes:
            if isinstance(node, ast.ImportFrom) and node.module:
                if node.module.startswith("synapse_channel"):
                    found.setdefault(node.module, set()).update(alias.name for alias in node.names)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("synapse_channel"):
                        found.setdefault(alias.name, set())
            elif isinstance(node, ast.Call):
                target = _dynamic_import_target(node)
                if target is not None and _CORE_MODULE_NAME.fullmatch(target):
                    dynamic.setdefault(relative, set()).add(target)
            elif (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and id(node) not in in_import_call
                and _CORE_MODULE_NAME.fullmatch(node.value)
            ):
                named.setdefault(relative, set()).add(node.value)
    return CoreImports(
        static={module: tuple(sorted(symbols)) for module, symbols in sorted(found.items())},
        dynamic={path: tuple(sorted(modules)) for path, modules in sorted(dynamic.items())},
        named={path: tuple(sorted(modules)) for path, modules in sorted(named.items())},
    )


def _production_core_imports() -> dict[str, tuple[str, ...]]:
    """Return the static Core imports of the packaged Fleet sources."""
    return _core_imports(ROOT).static


def test_packaged_manifest_matches_metadata_and_installed_core() -> None:
    """Bind the packaged contract to installed versions and supported wire formats."""
    contract = validate_installed_core_compatibility()

    assert contract.product_requirement == "synapse-channel==0.99.78"
    assert contract.test_window.current == "0.99.78"
    assert contract.test_window.n_minus_1 == "0.99.5"
    assert contract.wire_versions.hub_protocol == 7
    assert contract.wire_versions.federation_store == 1


def test_public_contract_records_released_artifact_without_closing_rc03() -> None:
    """Pin the verified Core wheel while preserving the separate supply-chain gate."""
    contract_doc = (ROOT / "docs/core-compatibility.md").read_text(encoding="utf-8")

    assert "Core 0.99.78 is published as an immutable PyPI wheel" in contract_doc
    assert "59ad792f39e3af72040841a4009b9d222dab4343ad840e3a74d9abf56e2fa5e7" in contract_doc
    assert "does not replace the" in contract_doc
    assert (
        "multi-platform CI, SBOM, provenance, or publication gates owned by the "
        "supply-chain release gate" in " ".join(contract_doc.split())
    )


def test_manifest_exactly_covers_production_core_imports() -> None:
    """Require the declared Core symbol inventory to equal production imports."""
    assert load_core_compatibility().consumed_symbol_map() == _production_core_imports()


def test_production_code_imports_core_only_through_the_federation_interface() -> None:
    """Keep static Core imports on the federation surface and name every other Core module.

    The compatibility runtime alone uses a literal dynamic import,
    ``synapse_channel``, to bind package provenance. The Windows SID/DACL
    proof uses the federation interface from the Windows-only call sites.

    Two Core modules are named in the compatibility runtime's table of version
    seams and imported through it: ``synapse_channel.core.protocol`` (the wire
    version) and ``synapse_channel.core.federation_store`` (the store version).
    Owner: fleet. Reason: the validator also inspects the diagnostic N-1 Core,
    which predates ``synapse_channel.federation_api``, so both versions are read
    where every supported Core defines them.

    Any other Core module, named in an import call or held as a string, fails
    this comparison. A module name assembled at run time is outside what the
    scan can see.
    """
    imports = _core_imports(ROOT)
    assert set(imports.static) <= TYPED_FEDERATION_MODULES
    assert "synapse_channel.federation_api" not in imports.static
    assert imports.dynamic == {
        "src/synapse_fleet/core_compatibility_runtime.py": ("synapse_channel",),
    }
    assert imports.named == {
        "src/synapse_fleet/core_compatibility_runtime.py": (
            "synapse_channel.core.federation_store",
            "synapse_channel.core.protocol",
        ),
    }


def test_a_new_core_module_name_is_outside_the_allow_list(tmp_path: Path) -> None:
    """Show that a fresh Core module, in an import call or in a table, is recorded.

    A string that only resembles a module name (a file path, a pattern, a
    distribution name, prose) is not recorded, and the literal of an import
    call is recorded once, as that call.
    """
    package = tmp_path / "src" / "synapse_fleet"
    package.mkdir(parents=True)
    (package / "extra.py").write_text(
        "\n".join(
            (
                "import importlib",
                "import os",
                "import synapse_channel.federation_api",
                "from os import path",
                "from . import local_helper",
                "import_module('synapse_channel.core.other')",
                "import_module('synapse_channel')",
                "import_module('json')",
                "import_module(module_name)",
                "import_module(1)",
                "import_module()",
                "__import__('synapse_channel.core.secure_path')",
                "importlib.import_module('synapse_channel.core.secure_path')",
                "os.path.join('synapse_channel')",
                "print('synapse_channel')",
                "(loader)('synapse_channel')",
                "SEAMS = {'WIRE': 'synapse_channel.core.in_a_table'}",
                "NAMES = ('synapse_channel.core.in_a_tuple', 'synapse_channel/__init__.py')",
                "OTHER = ['synapse_channel(?:x)', 'synapse-channel', 'see synapse_channel.core']",
                "import_module(SEAMS['WIRE'])",
                "",
            )
        ),
        encoding="utf-8",
    )
    imports = _core_imports(tmp_path)
    relative = "src/synapse_fleet/extra.py"
    assert imports.static == {"synapse_channel.federation_api": ()}
    assert imports.dynamic == {
        relative: (
            "synapse_channel",
            "synapse_channel.core.other",
            "synapse_channel.core.secure_path",
        )
    }
    assert imports.named == {
        relative: (
            "synapse_channel",
            "synapse_channel.core.in_a_table",
            "synapse_channel.core.in_a_tuple",
        )
    }


def test_capability_contract_binds_promotions_to_released_core() -> None:
    """Bind promoted capabilities to released Core symbols and explicit Fleet ownership."""
    capabilities = {
        item.capability_id: item for item in load_core_compatibility().capability_support
    }

    assert capabilities["client-mtls-follower"].status == "supported"
    causal = capabilities["content-bound-task-causality"]
    assert causal.mode == "preserve"
    assert causal.released_core_version == "0.99.78"
    assert causal.required_core_symbols == (
        ConsumedModule(
            "synapse_channel.core.task_causality",
            ("TASK_CAUSAL_PARENT_FIELD", "parse_task_causal_parent"),
        ),
    )
    assert capabilities["content-minimized-health"].owner == "fleet"
    backlog_view = capabilities["forward-backlog-view"]
    assert (backlog_view.owner, backlog_view.mode, backlog_view.promotion_gate) == (
        "fleet",
        "operate",
        "fleet-source",
    )
    assert backlog_view.surfaces == ("fleet-doctor",)
    assert capabilities["hub-local-coordination-security-clients"].status == "core-owned"
    windows_trust = capabilities["windows-owner-only-trust-inputs"]
    assert windows_trust.status == "supported"
    assert windows_trust.released_core_version == "0.99.78"
    assert windows_trust.required_core_symbols == (
        ConsumedModule(
            "synapse_channel.federation_api.security",
            (
                "SecurePathError",
                "WindowsAce",
                "assert_owner_only_file_path",
                "current_user_key",
                "evaluate_windows_owner_only_policy",
            ),
        ),
    )
    assert capabilities["multihub-serving-policy"].status == "supported"
    assert capabilities["multihub-serving-policy"].promotion_gate == "installed-core"
    assert capabilities["multihub-serving-policy"].released_core_version == "0.99.78"
    assert capabilities["multihub-serving-policy"].required_core_symbols
    relay = capabilities["operator-relay-dead-letter-forwarding"]
    assert relay.status == "supported"
    assert relay.released_core_version == "0.99.78"


def test_hub_features_from_core_0_99_27_onwards_are_admitted_as_core_owned() -> None:
    """Delivery, attachments and message forwarding are admitted, not operated, by Fleet."""
    capabilities = {
        item.capability_id: item for item in load_core_compatibility().capability_support
    }
    for capability_id in (
        "cross-hub-message-forwarding",
        "scoped-attachments",
        "session-bound-delivery",
    ):
        item = capabilities[capability_id]
        assert (item.owner, item.status, item.promotion_gate) == (
            "core",
            "core-owned",
            "core-ownership",
        )
        assert item.released_core_version is None
        assert item.required_core_symbols == ()
        assert "core-hub" in item.surfaces


def test_supported_capability_requires_exact_product_release() -> None:
    """Reject a promoted capability lacking the exact required product Core release."""
    payload = _payload()
    capabilities = payload["capability_support"]
    assert isinstance(capabilities, list)
    serving = next(
        item
        for item in capabilities
        if isinstance(item, dict) and item.get("capability_id") == "multihub-serving-policy"
    )
    serving["released_core_version"] = None

    with pytest.raises(CoreCompatibilityError, match="exact product Core version"):
        parse_core_compatibility(json.dumps(payload))


def test_promoted_capability_symbols_must_exist_in_the_installed_product_core() -> None:
    """Refuse promotion when its declared symbol is absent from installed Core."""
    payload = _payload()
    capabilities = payload["capability_support"]
    assert isinstance(capabilities, list)
    serving = next(
        item
        for item in capabilities
        if isinstance(item, dict) and item.get("capability_id") == "multihub-serving-policy"
    )
    serving["required_core_symbols"] = {
        "synapse_channel.core.multihub_serving_config": ["NOT_A_CORE_SYMBOL"]
    }
    promoted = parse_core_compatibility(json.dumps(payload))

    with pytest.raises(CoreCompatibilityError, match="promoted capability.*lacks symbols"):
        validate_installed_core_compatibility(promoted)


def test_promoted_capability_module_must_exist_in_the_installed_product_core() -> None:
    """Refuse promotion when its required module is absent from installed Core."""
    payload = _payload()
    capabilities = payload["capability_support"]
    assert isinstance(capabilities, list)
    serving = next(
        item
        for item in capabilities
        if isinstance(item, dict) and item.get("capability_id") == "multihub-serving-policy"
    )
    serving["required_core_symbols"] = {
        "synapse_channel.core.module_that_does_not_exist": ["RequiredSymbol"]
    }
    promoted = parse_core_compatibility(json.dumps(payload))

    with pytest.raises(
        CoreCompatibilityError,
        match="promoted capability.*lacks required Core module",
    ):
        validate_installed_core_compatibility(promoted)


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda item: item.update(required_core_symbols={}),
            "must declare required Core symbols",
        ),
        (
            lambda item: item.update(released_core_version="0.99.50"),
            "pending Core capabilities must not assert",
        ),
        (
            lambda item: item.update(owner="fleet"),
            "must be Core-owned or shared",
        ),
    ],
)
def test_parser_enforces_installed_core_promotion_invariants(
    mutate: object,
    message: str,
) -> None:
    """Reject promotion metadata inconsistent with the capability's release gate."""
    payload = _payload()
    capabilities = payload["capability_support"]
    assert isinstance(capabilities, list)
    serving = next(
        item
        for item in capabilities
        if isinstance(item, dict) and item.get("capability_id") == "multihub-serving-policy"
    )
    serving["status"] = "pending-core-release"
    serving["released_core_version"] = None
    assert callable(mutate)
    mutate(serving)

    with pytest.raises(CoreCompatibilityError, match=message):
        parse_core_compatibility(json.dumps(payload))


@pytest.mark.parametrize(
    ("capability_id", "updates", "message"),
    [
        ("multihub-serving-policy", {"owner": "operator"}, "owner is unsupported"),
        ("multihub-serving-policy", {"mode": "publish"}, "mode is unsupported"),
        ("multihub-serving-policy", {"status": "ready"}, "status is unsupported"),
        (
            "multihub-serving-policy",
            {"promotion_gate": "manual"},
            "promotion gate is unsupported",
        ),
        ("multihub-serving-policy", {"surfaces": []}, "surfaces must not be empty"),
        (
            "client-mtls-follower",
            {"owner": "core"},
            "fleet-source capabilities must be Fleet-owned",
        ),
        (
            "client-mtls-follower",
            {"released_core_version": "0.99.50"},
            "must not assert Core release evidence",
        ),
        (
            "hub-local-coordination-security-clients",
            {"owner": "fleet"},
            "core-ownership capabilities must be Core-owned",
        ),
        (
            "hub-local-coordination-security-clients",
            {"released_core_version": "0.99.50"},
            "must not assert Fleet support evidence",
        ),
        (
            "multihub-serving-policy",
            {"status": "core-owned"},
            "require a supported or pending status",
        ),
    ],
)
def test_parser_rejects_every_capability_boundary_mismatch(
    capability_id: str,
    updates: dict[str, object],
    message: str,
) -> None:
    """Reject mutations that contradict a capability's declared ownership or support mode."""
    payload = _payload()
    capabilities = payload["capability_support"]
    assert isinstance(capabilities, list)
    capability = next(
        item
        for item in capabilities
        if isinstance(item, dict) and item.get("capability_id") == capability_id
    )
    capability.update(updates)

    with pytest.raises(CoreCompatibilityError, match=message):
        parse_core_compatibility(json.dumps(payload))


def test_parser_rejects_empty_and_noncanonical_capability_collections() -> None:
    """Require a nonempty capability inventory in unique canonical order."""
    payload = _payload()
    payload["capability_support"] = []
    with pytest.raises(CoreCompatibilityError, match="non-empty array"):
        parse_core_compatibility(json.dumps(payload))

    payload = _payload()
    capabilities = payload["capability_support"]
    assert isinstance(capabilities, list)
    capabilities.reverse()
    with pytest.raises(CoreCompatibilityError, match="unique and canonically sorted"):
        parse_core_compatibility(json.dumps(payload))


def test_diagnostic_validator_refuses_the_product_environment() -> None:
    """Prevent the diagnostic N-1 validator from qualifying the product installation."""
    with pytest.raises(CoreCompatibilityError, match="not the diagnostic N-1 release"):
        validate_diagnostic_core_compatibility()


def test_diagnostic_validator_excludes_product_only_imports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep product-only symbol requirements outside the diagnostic N-1 contract."""
    contract = replace(
        load_core_compatibility(),
        consumed_modules=(ConsumedModule("synapse_channel.core.product_only", ("Future",)),),
    )
    monkeypatch.setattr(runtime, "_installed_core_version", lambda _contract: "0.99.5")
    monkeypatch.setattr(runtime, "_validate_imported_core_provenance", lambda _version: None)

    assert validate_diagnostic_core_compatibility(contract) is contract


def test_historical_evidence_profiles_remain_exact() -> None:
    """Preserve the original version, commit, and wheel identities of historical evidence."""
    profiles = {item.profile_id: item for item in load_core_compatibility().evidence_profiles}

    assert {
        key: (item.core_version, item.fleet_commit, item.wheel_sha256)
        for key, item in profiles.items()
    } == {
        "cross-hub-audit-equality": (
            "0.99.2",
            "015b145c537c64b03334bc090bdba5ad04299506",
            "9f2cb69263b099bbcd19f4ab45d79cbe2b02ba802800bff7e449d8445c0bcc8c",
        ),
        "cross-hub-dependency-unblock": (
            "0.99.2",
            "dda17fcd1f28b21f49ca438389a08f0518c91d27",
            "ce088ea84785ff4454a769878aa3fd446c04cb0f20a2be9d09d18b3ebb041440",
        ),
        "cross-hub-federated-otel": (
            "0.99.2",
            "1a19f4fddd5bf325426ab7bb62b752fd22682f1e",
            "513490da4daaa17a9f0a82ef3ce0ffa8c76afcf50497fbea181b2b590faf550a",
        ),
        "cross-hub-partition-recovery": (
            "0.99.2",
            "2c39a7a8a5698ecedac4775851daca50c70655b7",
            "41199f160019696c72d7f7c27f4bb1d31e0166cd85e8596a3a6cbc093334bb3c",
        ),
    }


def test_parser_rejects_duplicate_and_unknown_fields() -> None:
    """Reject ambiguous duplicate fields and additions outside the compatibility schema."""
    text = MANIFEST.read_text(encoding="utf-8")
    line = f'\n  "fleet_version": "{_payload()["fleet_version"]}",'
    assert text.count(line) == 1
    duplicated = text.replace(line, line + line, 1)
    with pytest.raises(CoreCompatibilityError, match="duplicate compatibility field"):
        parse_core_compatibility(duplicated)

    payload = _payload()
    payload["unexpected"] = True
    with pytest.raises(CoreCompatibilityError, match="fields must be exactly"):
        parse_core_compatibility(json.dumps(payload))


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("schema_version", "future", "unsupported compatibility schema"),
        ("fleet_version", "0.8", "invalid value"),
        ("required_features", ["z", "a"], "canonical sorted order"),
        ("wire_versions", {"hub_protocol": True, "federation_store": 1}, "positive integer"),
    ],
)
def test_parser_rejects_invalid_schema_types_and_order(
    field: str, value: object, message: str
) -> None:
    """Reject schema values with invalid types or noncanonical ordering."""
    payload = _payload()
    payload[field] = value

    with pytest.raises(CoreCompatibilityError, match=message):
        parse_core_compatibility(json.dumps(payload))


def test_parser_rejects_the_previous_schema_with_its_coded_profile_ids() -> None:
    """A version-two manifest, whose evidence profiles used planning-coded ids, is refused."""
    payload = _payload()
    payload["schema_version"] = "synapse-fleet.core-compatibility.v2"
    profiles = cast(list[dict[str, object]], payload["evidence_profiles"])
    for profile in profiles:
        profile["profile_id"] = str(profile["profile_id"]).replace("cross-hub-", "d3-", 1)

    with pytest.raises(CoreCompatibilityError, match="unsupported compatibility schema"):
        parse_core_compatibility(json.dumps(payload))


def test_parser_rejects_non_finite_json_and_malformed_evidence() -> None:
    """Reject nonfinite wire versions and invalid evidence hashes during parsing."""
    text = MANIFEST.read_text(encoding="utf-8").replace('"hub_protocol": 7', '"hub_protocol": NaN')
    with pytest.raises(CoreCompatibilityError, match="non-finite JSON"):
        parse_core_compatibility(text)

    payload = _payload()
    profiles = payload["evidence_profiles"]
    assert isinstance(profiles, list)
    assert isinstance(profiles[0], dict)
    profiles[0]["wheel_sha256"] = "short"
    with pytest.raises(CoreCompatibilityError, match="wheel_sha256 has an invalid value"):
        parse_core_compatibility(json.dumps(payload))


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ([], "must be an object"),
        ({}, "fields must be exactly"),
    ],
)
def test_parser_rejects_invalid_root_objects(payload: object, message: str) -> None:
    """Require a compatibility document object before validating its fields."""
    with pytest.raises(CoreCompatibilityError, match=message):
        parse_core_compatibility(json.dumps(payload))


def test_parser_rejects_invalid_json_and_empty_scalar() -> None:
    """Reject malformed JSON and empty required scalar identifiers."""
    with pytest.raises(CoreCompatibilityError, match="not valid JSON"):
        parse_core_compatibility("{")

    payload = _payload()
    payload["schema_version"] = ""
    with pytest.raises(CoreCompatibilityError, match="non-empty string"):
        parse_core_compatibility(json.dumps(payload))


@pytest.mark.parametrize(
    ("features", "message"),
    [
        ("feature", "must be an array"),
        (["same", "same"], "must not contain duplicates"),
        ([], "must not be empty"),
    ],
)
def test_parser_rejects_invalid_feature_collections(features: object, message: str) -> None:
    """Require feature declarations to satisfy the contract's collection constraints."""
    payload = _payload()
    payload["required_features"] = features

    with pytest.raises(CoreCompatibilityError, match=message):
        parse_core_compatibility(json.dumps(payload))


@pytest.mark.parametrize(
    ("symbols", "message"),
    [
        ({}, "must be a non-empty object"),
        ({"synapse_channel.core.z": []}, "must name at least one symbol"),
        (
            {"synapse_channel.core.z": ["A"], "synapse_channel.core.a": ["A"]},
            "canonical sorted order",
        ),
    ],
)
def test_parser_rejects_invalid_consumed_symbols(symbols: object, message: str) -> None:
    """Reject malformed module and symbol inventories before runtime validation."""
    payload = _payload()
    payload["consumed_symbols"] = symbols

    with pytest.raises(CoreCompatibilityError, match=message):
        parse_core_compatibility(json.dumps(payload))


def test_parser_rejects_cross_field_and_evidence_drift() -> None:
    """Keep version pins, test windows, and historical evidence mutually consistent."""
    payload = _payload()
    product = payload["product_core"]
    assert isinstance(product, dict)
    product["requirement"] = "synapse-channel>=0.99.50"
    with pytest.raises(CoreCompatibilityError, match="one exact version pin"):
        parse_core_compatibility(json.dumps(payload))

    payload = _payload()
    window = payload["test_window"]
    assert isinstance(window, dict)
    window["current"] = "0.99.3"
    with pytest.raises(CoreCompatibilityError, match="product Core and one prior"):
        parse_core_compatibility(json.dumps(payload))

    payload = _payload()
    payload["evidence_profiles"] = []
    with pytest.raises(CoreCompatibilityError, match="non-empty array"):
        parse_core_compatibility(json.dumps(payload))

    payload = _payload()
    profiles = payload["evidence_profiles"]
    assert isinstance(profiles, list) and isinstance(profiles[0], dict)
    profiles[0]["fleet_version"] = "0.0.0"
    assert parse_core_compatibility(json.dumps(payload)).evidence_profiles[0].fleet_version == (
        "0.0.0"
    )
    for newer in ("9.0.0", "0.9.0", "0.8.10"):
        profiles[0]["fleet_version"] = newer
        payload["fleet_version"] = "0.8.9"
        with pytest.raises(CoreCompatibilityError, match="newer than the manifest"):
            parse_core_compatibility(json.dumps(payload))

    payload = _payload()
    profiles = payload["evidence_profiles"]
    assert isinstance(profiles, list) and isinstance(profiles[0], dict)
    assert isinstance(profiles[1], dict)
    profiles[1]["profile_id"] = profiles[0]["profile_id"]
    with pytest.raises(CoreCompatibilityError, match="ids must be unique"):
        parse_core_compatibility(json.dumps(payload))


def test_runtime_validator_rejects_metadata_and_core_drift(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Refuse missing installation metadata and mismatched Fleet or Core version pins."""
    contract = load_core_compatibility()

    with monkeypatch.context() as patch:

        def missing_version(_name: str) -> str:
            raise PackageNotFoundError

        patch.setattr(runtime, "version", missing_version)
        with pytest.raises(CoreCompatibilityError, match="must both be installed"):
            validate_installed_core_compatibility(contract)

    with pytest.raises(CoreCompatibilityError, match="Fleet version disagrees"):
        validate_installed_core_compatibility(replace(contract, fleet_version="9.9.9"))
    with pytest.raises(CoreCompatibilityError, match="no single exact product Core pin"):
        validate_installed_core_compatibility(
            replace(contract, product_requirement="synapse-channel==0.0.0")
        )
    with pytest.raises(CoreCompatibilityError, match="product requirement"):
        validate_installed_core_compatibility(replace(contract, product_core_version="0.0.0"))


def test_runtime_validator_rejects_imported_core_version_drift(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject an imported Core package whose version differs from installed metadata."""

    def import_shadow(name: str) -> object:
        if name == "synapse_channel":
            return SimpleNamespace(__version__="0.99.14", __file__=__file__)
        return import_module(name)

    monkeypatch.setattr("synapse_fleet.core_compatibility_runtime.import_module", import_shadow)
    assert isinstance(runtime._core_seam("STORE_VERSION"), int)

    with pytest.raises(CoreCompatibilityError, match="imported Core version disagrees"):
        validate_installed_core_compatibility()


def test_runtime_validator_rejects_unverifiable_core_provenance(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Refuse imported Core sources with absent or unreadable provenance paths."""

    def import_without_file(_name: str) -> object:
        return SimpleNamespace(__version__="0.99.50", __file__=None)

    with monkeypatch.context() as patch:
        patch.setattr("synapse_fleet.core_compatibility_runtime.import_module", import_without_file)
        with pytest.raises(CoreCompatibilityError, match="no verifiable source path"):
            runtime._validate_imported_core_provenance("0.99.50")

    missing_init = tmp_path / "missing" / "synapse_channel" / "__init__.py"

    def import_missing_file(_name: str) -> object:
        return SimpleNamespace(__version__="0.99.50", __file__=str(missing_init))

    monkeypatch.setattr(
        "synapse_fleet.core_compatibility_runtime.import_module", import_missing_file
    )
    with pytest.raises(CoreCompatibilityError, match="provenance could not be verified"):
        runtime._validate_imported_core_provenance("0.99.50")


@pytest.mark.parametrize(
    ("validator", "metadata_version"),
    [
        (validate_installed_core_compatibility, "0.99.78"),
        (validate_diagnostic_core_compatibility, "0.99.5"),
    ],
)
def test_runtime_validators_reject_core_source_shadowing(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    validator: Callable[[], object],
    metadata_version: str,
) -> None:
    """Reject a matching-version source shadow outside the installed distribution."""
    shadow_init = tmp_path / "synapse_channel" / "__init__.py"
    shadow_init.parent.mkdir()
    shadow_init.write_text("# source-shadow probe\n", encoding="utf-8")

    def import_shadow(name: str) -> object:
        if name == "synapse_channel":
            return SimpleNamespace(__version__=metadata_version, __file__=str(shadow_init))
        return import_module(name)

    monkeypatch.setattr("synapse_fleet.core_compatibility_runtime.import_module", import_shadow)
    monkeypatch.setattr(runtime, "_installed_core_version", lambda _contract: metadata_version)
    assert isinstance(runtime._core_seam("WIRE_PROTOCOL_VERSION"), int)

    with pytest.raises(CoreCompatibilityError, match="does not come from installed distribution"):
        validator()


def test_runtime_validator_rejects_wire_store_and_symbol_drift() -> None:
    """Require installed Core to match wire versions, store versions, and consumed symbols."""
    contract = load_core_compatibility()

    with pytest.raises(CoreCompatibilityError, match="hub wire version"):
        validate_installed_core_compatibility(
            replace(contract, wire_versions=replace(contract.wire_versions, hub_protocol=999))
        )
    with pytest.raises(CoreCompatibilityError, match="federation-store version"):
        validate_installed_core_compatibility(
            replace(contract, wire_versions=replace(contract.wire_versions, federation_store=999))
        )
    with pytest.raises(CoreCompatibilityError, match="lacks symbols"):
        validate_installed_core_compatibility(
            replace(
                contract,
                consumed_modules=(
                    ConsumedModule("synapse_channel.core.protocol", ("NOT_A_CORE_SYMBOL",)),
                ),
            )
        )


@pytest.mark.parametrize(("manifest_offset", "accepted"), [(1, True), (0, True), (-1, False)])
def test_diagnostic_validator_accepts_an_older_wire_but_never_a_newer_one(
    monkeypatch: pytest.MonkeyPatch, manifest_offset: int, accepted: bool
) -> None:
    """N-1 may speak an older wire (peers negotiate down); a newer wire is never N-1."""
    from synapse_channel.core.protocol import WIRE_PROTOCOL_VERSION

    contract = load_core_compatibility()
    manifest_wire = WIRE_PROTOCOL_VERSION + manifest_offset
    contract = replace(
        contract, wire_versions=replace(contract.wire_versions, hub_protocol=manifest_wire)
    )
    monkeypatch.setattr(
        runtime, "_installed_core_version", lambda _contract: contract.test_window.n_minus_1
    )
    monkeypatch.setattr(runtime, "_validate_imported_core_provenance", lambda _version: None)
    if accepted:
        assert validate_diagnostic_core_compatibility(contract) is contract
    else:
        with pytest.raises(CoreCompatibilityError, match="hub wire version"):
            validate_diagnostic_core_compatibility(contract)


def test_diagnostic_validator_runs_on_a_core_without_the_federation_interface(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The N-1 member predates ``synapse_channel.federation_api``; its seams still validate."""
    contract = load_core_compatibility()
    monkeypatch.setitem(sys.modules, "synapse_channel.federation_api", None)
    monkeypatch.setattr(
        runtime, "_installed_core_version", lambda _contract: contract.test_window.n_minus_1
    )
    monkeypatch.setattr(runtime, "_validate_imported_core_provenance", lambda _version: None)
    assert validate_diagnostic_core_compatibility(contract) is contract
    with pytest.raises(ImportError):
        import_module("synapse_channel.federation_api")


def test_diagnostic_validator_accepts_only_the_explicit_n_minus_1_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Admit the declared prior Core release through the diagnostic validator."""
    contract = load_core_compatibility()

    with monkeypatch.context() as patch:
        patch.setattr(
            runtime,
            "_installed_core_version",
            lambda _contract: contract.test_window.n_minus_1,
        )
        patch.setattr(runtime, "_validate_imported_core_provenance", lambda _version: None)
        assert validate_diagnostic_core_compatibility(contract) is contract
