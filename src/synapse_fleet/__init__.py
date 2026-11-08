# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — package root
"""Multi-machine fleet fabric for SYNAPSE CHANNEL (commercial tier).

Builds against the released open-source core (exact pin in
``pyproject.toml``) and adds the operational layer of the federation
fabric: the durable hub-to-hub sync daemon, its persisted peer mirror,
and fleet status surfaces. The wire protocol and federation primitives
stay in the open-source core — this package operates them.

The public conveniences are loaded on first access. This keeps the package
metadata and diagnostic compatibility surface importable with the declared
N−1 Core without pretending that N−1 can operate current Fleet features.
"""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from synapse_fleet.claim_forward_cache import LeaseGrantCache
    from synapse_fleet.claim_forward_protocol import ClaimForwardProtocolError
    from synapse_fleet.claim_forwarding import (
        ClaimForwardExhausted,
        ClaimForwardMetrics,
        ResilientClaimForwarder,
        RetryPolicy,
    )
    from synapse_fleet.core_compatibility import (
        CoreCompatibility,
        CoreCompatibilityError,
        load_core_compatibility,
    )
    from synapse_fleet.core_compatibility_runtime import (
        validate_diagnostic_core_compatibility,
        validate_installed_core_compatibility,
    )
    from synapse_fleet.doctor import DoctorReport, PeerDiagnosis, diagnose
    from synapse_fleet.observed_view import ObservedFleetView, build_observed_view
    from synapse_fleet.peer_journal import PeerJournal
    from synapse_fleet.sync_daemon import BackoffPolicy, PeerLink, SyncDaemon

__version__ = "0.10.0"

_EXPORTS = {
    "BackoffPolicy": ("synapse_fleet.sync_daemon", "BackoffPolicy"),
    "ClaimForwardExhausted": ("synapse_fleet.claim_forwarding", "ClaimForwardExhausted"),
    "ClaimForwardMetrics": ("synapse_fleet.claim_forwarding", "ClaimForwardMetrics"),
    "ClaimForwardProtocolError": (
        "synapse_fleet.claim_forward_protocol",
        "ClaimForwardProtocolError",
    ),
    "CoreCompatibility": ("synapse_fleet.core_compatibility", "CoreCompatibility"),
    "CoreCompatibilityError": ("synapse_fleet.core_compatibility", "CoreCompatibilityError"),
    "DoctorReport": ("synapse_fleet.doctor", "DoctorReport"),
    "ObservedFleetView": ("synapse_fleet.observed_view", "ObservedFleetView"),
    "PeerDiagnosis": ("synapse_fleet.doctor", "PeerDiagnosis"),
    "PeerJournal": ("synapse_fleet.peer_journal", "PeerJournal"),
    "PeerLink": ("synapse_fleet.sync_daemon", "PeerLink"),
    "LeaseGrantCache": ("synapse_fleet.claim_forward_cache", "LeaseGrantCache"),
    "ResilientClaimForwarder": ("synapse_fleet.claim_forwarding", "ResilientClaimForwarder"),
    "RetryPolicy": ("synapse_fleet.claim_forwarding", "RetryPolicy"),
    "SyncDaemon": ("synapse_fleet.sync_daemon", "SyncDaemon"),
    "build_observed_view": ("synapse_fleet.observed_view", "build_observed_view"),
    "diagnose": ("synapse_fleet.doctor", "diagnose"),
    "load_core_compatibility": (
        "synapse_fleet.core_compatibility",
        "load_core_compatibility",
    ),
    "validate_diagnostic_core_compatibility": (
        "synapse_fleet.core_compatibility_runtime",
        "validate_diagnostic_core_compatibility",
    ),
    "validate_installed_core_compatibility": (
        "synapse_fleet.core_compatibility_runtime",
        "validate_installed_core_compatibility",
    ),
}


def __getattr__(name: str) -> Any:
    """Load one documented package-root export on first access."""
    try:
        module_name, attribute_name = _EXPORTS[name]
    except KeyError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
    value = getattr(import_module(module_name), attribute_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    """Expose lazy public names to interactive discovery."""
    return sorted({*globals(), *__all__})


__all__ = [
    "BackoffPolicy",
    "ClaimForwardExhausted",
    "ClaimForwardMetrics",
    "ClaimForwardProtocolError",
    "CoreCompatibility",
    "CoreCompatibilityError",
    "DoctorReport",
    "ObservedFleetView",
    "PeerDiagnosis",
    "PeerJournal",
    "PeerLink",
    "LeaseGrantCache",
    "ResilientClaimForwarder",
    "RetryPolicy",
    "SyncDaemon",
    "__version__",
    "build_observed_view",
    "diagnose",
    "load_core_compatibility",
    "validate_diagnostic_core_compatibility",
    "validate_installed_core_compatibility",
]
