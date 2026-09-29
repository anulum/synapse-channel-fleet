# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the follower's own identity key (F06-PROXY-FOLLOWER-IDENTITY)
"""Load the configured identity key that signs the follower's pull frames.

A hub that requires identity binding admits a Fleet follower when either its
pinned client certificate proves the follower's name (a serving grant) or the
pull frame carries an identity signature the hub's trust bundle verifies. A
TLS-terminating proxy removes the client certificate, so only the signature
reaches such a hub. The versioned config names an owner-only Ed25519 PEM key and
the key id the hubs enrolled it under, for the configured ``local_id``.
"""

from __future__ import annotations

from synapse_channel.core.identity_keys import IdentityKeyError
from synapse_channel.core.peer_identity import (
    PeerRegistrationSigner,
    load_peer_registration_signer,
)

from synapse_fleet.fleet_config import FleetConfig, FleetConfigError


def configured_signer(config: FleetConfig) -> PeerRegistrationSigner | None:
    """Return the signer for ``config``'s identity key, or ``None`` without one.

    Parameters
    ----------
    config : FleetConfig
        Validated versioned configuration.

    Returns
    -------
    PeerRegistrationSigner | None
        Signer for every peer's pull frames; ``None`` sends them unsigned.

    Raises
    ------
    FleetConfigError
        If the key file is missing, not owner-only, or not an Ed25519 PEM key.
        The diagnostic names the file, never key material.
    """
    if config.identity is None:
        return None
    try:
        return load_peer_registration_signer(config.identity.key_file, config.identity.key_id)
    except IdentityKeyError as exc:
        raise FleetConfigError(f"identity key_file is unusable: {exc}") from None
