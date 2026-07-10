# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — operator trust config for the deny-by-default pull gate
"""Build the per-poll authoriser from an operator trust file.

The open-source core carries the deny-by-default federation gate
(``peer_authoriser`` composing the federation bundle, the mutual-TLS pin
bundle, and a per-peer credential). The core loads the federation side
from a store file but leaves the mutual-TLS side to the operator; this
module is that operator ceremony: one JSON trust file naming, per peer,
the pinned certificate and the domain/namespace/signing-key it is
followed under. When the daemon is given a trust config, every poll of
every peer is re-authorised (expiry and revocation re-sampled per call);
a peer absent from the config is refused rather than followed openly
(fail-closed).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from synapse_channel.core.federation_store import bundle_from_store
from synapse_channel.core.multihub_federation import (
    MultiHubAuthoriser,
    MultiHubPeerCredential,
    peer_authoriser,
)

_REQUIRED_PEER_FIELDS = ("domain_id", "namespace", "signing_key_id", "certfile")


class FleetTrustError(RuntimeError):
    """The operator trust config is malformed, incomplete, or unusable."""


@dataclass(frozen=True)
class PeerTrust:
    """The pinned trust material for one followed peer.

    Parameters
    ----------
    domain_id : str
        The peer's trust-domain id (looked up in both bundles).
    namespace : str
        The local namespace whose log is pulled; the peering must grant it.
    signing_key_id : str
        The peer's event-signing key id both bundles must accept.
    certfile : str
        Path to the peer's pinned PEM/DER certificate.
    revoked : bool
        Operator kill switch; a revoked entry always denies.
    """

    domain_id: str
    namespace: str
    signing_key_id: str
    certfile: str
    revoked: bool = False


class FederationTrust:
    """Operator trust config that yields per-peer authorisers.

    Parameters
    ----------
    federation_store : str | Path
        Federation store file (the peered-domain policy).
    peers : dict[str, PeerTrust]
        Trust material keyed by peer id.

    Raises
    ------
    FleetTrustError
        If the federation store cannot be loaded.
    """

    def __init__(self, federation_store: str | Path, peers: dict[str, PeerTrust]) -> None:
        """Load the federation bundle once and hold the peer trust map."""
        try:
            self._federation = bundle_from_store(federation_store)
        except Exception as exc:
            raise FleetTrustError(f"federation store unusable: {exc}") from exc
        self._peers = peers

    @classmethod
    def load(cls, *, federation_store: str | Path, trust_config: str | Path) -> FederationTrust:
        """Load a trust config from its JSON file.

        Parameters
        ----------
        federation_store : str | Path
            Federation store file.
        trust_config : str | Path
            JSON file with a top-level ``peers`` mapping.

        Returns
        -------
        FederationTrust
            Ready to issue authorisers.

        Raises
        ------
        FleetTrustError
            If the file is missing, not JSON, or any peer entry omits a
            required field.
        """
        path = Path(trust_config)
        try:
            document = json.loads(path.read_text())
        except FileNotFoundError as exc:
            raise FleetTrustError(f"trust config not found: {path}") from exc
        except json.JSONDecodeError as exc:
            raise FleetTrustError(f"trust config is not valid JSON: {exc}") from exc
        raw_peers = document.get("peers")
        if not isinstance(raw_peers, dict) or not raw_peers:
            raise FleetTrustError("trust config must have a non-empty 'peers' mapping")
        peers: dict[str, PeerTrust] = {}
        for peer_id, entry in raw_peers.items():
            if not isinstance(entry, dict):
                raise FleetTrustError(f"peer {peer_id!r} entry must be an object")
            missing = [field for field in _REQUIRED_PEER_FIELDS if not entry.get(field)]
            if missing:
                raise FleetTrustError(f"peer {peer_id!r} missing fields: {', '.join(missing)}")
            peers[peer_id] = PeerTrust(
                domain_id=str(entry["domain_id"]),
                namespace=str(entry["namespace"]),
                signing_key_id=str(entry["signing_key_id"]),
                certfile=str(entry["certfile"]),
                revoked=bool(entry.get("revoked", False)),
            )
        return cls(federation_store, peers)

    def certfile_for(self, peer_id: str) -> str | None:
        """Return the pinned certificate path for one configured peer.

        Parameters
        ----------
        peer_id : str
            Peer to look up.

        Returns
        -------
        str | None
            Path to the peer's pinned PEM certificate, or ``None`` when
            the peer is not in the trust config (the caller's transport
            then stays on its default; the per-poll authoriser still
            refuses the unconfigured peer).
        """
        trust = self._peers.get(peer_id)
        return None if trust is None else trust.certfile

    def authoriser_for(self, peer_id: str, clock: Callable[[], float]) -> MultiHubAuthoriser:
        """Return the deny-by-default authoriser for one peer.

        Parameters
        ----------
        peer_id : str
            Peer to authorise; must be present in the trust config.
        clock : Callable[[], float]
            Wall clock in UNIX epoch seconds, re-sampled by the authoriser
            on every call to match persisted peering ``expires_at`` values.

        Returns
        -------
        MultiHubAuthoriser
            Zero-argument gate the transport consults before each fetch.

        Raises
        ------
        FleetTrustError
            If the peer is absent (fail-closed — an unconfigured peer is
            never followed openly), if the peer is revoked, or if the
            mutual-TLS support (``cryptography``) is not installed.
        """
        trust = self._peers.get(peer_id)
        if trust is None:
            raise FleetTrustError(
                f"peer {peer_id!r} is not in the trust config; refusing to follow it"
            )
        if trust.revoked:
            raise FleetTrustError(f"peer {peer_id!r} is revoked in the trust config")
        try:
            from synapse_channel.core.tls import (
                MTLSPeerTrustBundle,
                MTLSTrustedPeer,
                certificate_sha256_pin,
            )

            pin = certificate_sha256_pin(trust.certfile)
        except ModuleNotFoundError as exc:
            raise FleetTrustError(
                "mutual-TLS support requires the optional 'cryptography' dependency;"
                " install synapse-channel-fleet[mtls]"
            ) from exc
        except (OSError, ValueError) as exc:
            raise FleetTrustError(
                f"peer {peer_id!r} certificate unusable ({trust.certfile}): {exc}"
            ) from exc
        mtls = MTLSPeerTrustBundle(
            peers={
                trust.domain_id: MTLSTrustedPeer(
                    peer_id=trust.domain_id,
                    certificate_pins=frozenset({pin}),
                    signing_key_ids=frozenset({trust.signing_key_id}),
                    projects=frozenset({trust.namespace}),
                )
            }
        )
        credential = MultiHubPeerCredential(
            domain_id=trust.domain_id,
            namespace=trust.namespace,
            signing_key_id=trust.signing_key_id,
            certfile=trust.certfile,
        )
        return peer_authoriser(
            federation=self._federation, mtls=mtls, credential=credential, clock=clock
        )
