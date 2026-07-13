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
"""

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

__version__ = "0.8.1"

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
