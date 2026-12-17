# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — versioned live trust snapshots for deny-by-default pulls
"""Assemble one immutable trust snapshot before every peer poll.

The operator config, federation store, and selected certificates are captured
as exact bytes. A changed generation rebuilds policy and transport before the
request; an inaccessible or invalid input denies that poll without stale-state
fallback.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from synapse_channel.federation_api.identity import (
    MTLSPeerTrustBundle,
    MTLSTrustedPeer,
)
from synapse_channel.federation_api.peers import (
    FederationBundle,
    MultiHubAuthorisation,
    MultiHubAuthoriser,
    authorise_multihub_peer,
)

from synapse_fleet.safe_input_files import (
    UnsafeInputFileError,
    read_owner_only_file_nofollow,
)
from synapse_fleet.trust_config import (
    TRUST_CONFIG_VERSION,
    FleetTrustError,
    PeerTrust,
    parse_trust_config,
    read_trust_bytes,
)
from synapse_fleet.trust_policy import (
    certificate_material,
    generation_digest,
    parse_federation_store,
)

__all__ = [
    "TRUST_CONFIG_VERSION",
    "FederationTrust",
    "FleetTrustError",
    "PeerTrust",
    "TrustSnapshot",
]


def _finite_authorisation_now(value: object) -> float:
    """Validate one finite UNIX epoch timestamp for federation policy checks."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise FleetTrustError("authorisation clock must be finite")
    return float(value)


@dataclass(frozen=True)
class TrustSnapshot:
    """One immutable policy, credential, and certificate generation.

    Attributes
    ----------
    generation : str
        SHA-256 digest over the exact config, store, and certificate bytes.
    federation : FederationBundle
        Parsed federation policy from this generation.
    peer : PeerTrust
        Selected peer credential from this generation.
    certificate_pins : frozenset[str]
        Configured certificate pins still accepted by the federation policy.
    certificate_pem : str
        Normalised PEM certificates used to build the matching TLS context.
    signing_key_id : str
        Deterministic accepted key used by the pre-connect policy gate.
    client_certificate_pem : bytes | None, default=field(default=None, repr=False)
        Exact client-certificate chain captured for this generation.
    client_key_pem : bytes | None, default=field(default=None, repr=False)
        Exact private key captured for this generation and hidden from repr.
    """

    generation: str
    federation: FederationBundle
    peer: PeerTrust
    certificate_pins: frozenset[str]
    certificate_pem: str
    signing_key_id: str
    client_certificate_pem: bytes | None = field(default=None, repr=False)
    client_key_pem: bytes | None = field(default=None, repr=False)

    def authoriser(self, clock: Callable[[], float]) -> MultiHubAuthoriser:
        """Bind this immutable generation into the core authorisation gate.

        Parameters
        ----------
        clock : Callable[[], float]
            UNIX epoch clock sampled before every request.

        Returns
        -------
        MultiHubAuthoriser
            Gate evaluating only the policy and certificate in this snapshot.
        """
        peer = self.peer
        certificate_pin = min(self.certificate_pins)
        mtls = MTLSPeerTrustBundle(
            peers={
                peer.domain_id: MTLSTrustedPeer(
                    peer_id=peer.domain_id,
                    certificate_pins=self.certificate_pins,
                    signing_key_ids=frozenset({self.signing_key_id}),
                    projects=frozenset({peer.namespace}),
                )
            }
        )

        def authorise() -> MultiHubAuthorisation:
            return authorise_multihub_peer(
                federation=self.federation,
                mtls=mtls,
                certificate_pin=certificate_pin,
                domain_id=peer.domain_id,
                namespace=peer.namespace,
                signing_key_id=self.signing_key_id,
                now=clock(),
            )

        return authorise

    def require_authorised(
        self,
        *,
        clock: Callable[[], float] = time.time,
        now: float | None = None,
    ) -> MultiHubAuthorisation:
        """Evaluate this snapshot's federation policy and fail closed on denial.

        Parameters
        ----------
        clock : Callable[[], float], default=time.time
            UNIX epoch wall clock sampled when ``now`` is omitted.
        now : float | None, default=None
            Explicit finite UNIX epoch timestamp overriding ``clock``.

        Returns
        -------
        MultiHubAuthorisation
            Authorised core decision permitting this peer.

        Raises
        ------
        FleetTrustError
            If the clock timestamp is non-finite or the federation store revokes,
            expires, or otherwise denies this peer.
        """
        timestamp = _finite_authorisation_now(clock() if now is None else now)
        decision = self.authoriser(lambda: timestamp)()
        if not decision.allowed:
            raise FleetTrustError(
                f"peer domain {self.peer.domain_id!r} denied by federation policy: "
                f"{decision.reason}"
            )
        return decision


class FederationTrust:
    """Load live trust from retained authoritative paths.

    Construction retains the paths and starts with an empty per-peer snapshot
    cache.

    Parameters
    ----------
    federation_store : str | Path
        Versioned federation policy file.
    trust_config : str | Path
        Versioned operator trust configuration.
    client_certificate_file : str | Path | None, default=None
        PEM client certificate presented for mutual TLS; configured together
        with ``client_key_file``, or neither.
    client_key_file : str | Path | None, default=None
        PEM private key of the client certificate; configured together with
        ``client_certificate_file``, or neither.

    Raises
    ------
    FleetTrustError
        If only one of the client certificate and key files is configured.
    """

    def __init__(
        self,
        federation_store: str | Path,
        trust_config: str | Path,
        *,
        client_certificate_file: str | Path | None = None,
        client_key_file: str | Path | None = None,
    ) -> None:
        self._federation_store = Path(federation_store).expanduser()
        self._trust_config = Path(trust_config).expanduser()
        if (client_certificate_file is None) != (client_key_file is None):
            raise FleetTrustError(
                "client certificate and private key files must be configured together"
            )
        self._client_certificate_file = (
            None if client_certificate_file is None else Path(client_certificate_file).expanduser()
        )
        self._client_key_file = (
            None if client_key_file is None else Path(client_key_file).expanduser()
        )
        self._snapshots: dict[str, TrustSnapshot] = {}

    def _client_identity(self) -> tuple[bytes | None, bytes | None]:
        """Capture one paired owner-only client identity without path following."""
        if self._client_certificate_file is None or self._client_key_file is None:
            return None, None
        try:
            certificate = read_owner_only_file_nofollow(
                self._client_certificate_file,
                label="client certificate",
            )
            private_key = read_owner_only_file_nofollow(
                self._client_key_file,
                label="client private key",
            )
        except UnsafeInputFileError as exc:
            raise FleetTrustError(f"client identity unreadable: {exc}") from None
        return certificate, private_key

    @property
    def federation_store_path(self) -> Path:
        """Return the retained federation-store path.

        Returns
        -------
        Path
            Path read for every live snapshot attempt.
        """
        return self._federation_store

    @property
    def trust_config_path(self) -> Path:
        """Return the retained operator trust-config path.

        Returns
        -------
        Path
            Path read for every live snapshot attempt.
        """
        return self._trust_config

    @classmethod
    def load(
        cls,
        *,
        federation_store: str | Path,
        trust_config: str | Path,
        client_certificate_file: str | Path | None = None,
        client_key_file: str | Path | None = None,
    ) -> FederationTrust:
        """Validate the policy and configuration before retaining their paths.

        Certificate material is validated immediately before the first transport
        build, so later deletion or permission loss still denies the next poll.

        Parameters
        ----------
        federation_store : str | Path
            Versioned federation policy file.
        trust_config : str | Path
            Versioned operator trust configuration.
        client_certificate_file : str | Path | None, default=None
            PEM client certificate presented for mutual TLS; configured together
            with ``client_key_file``, or neither.
        client_key_file : str | Path | None, default=None
            PEM private key of the client certificate; configured together with
            ``client_certificate_file``, or neither.

        Returns
        -------
        FederationTrust
            Live loader with no cached peer snapshots.

        Raises
        ------
        FleetTrustError
            If either JSON document is inaccessible or invalid.
        """
        trust = cls(
            federation_store,
            trust_config,
            client_certificate_file=client_certificate_file,
            client_key_file=client_key_file,
        )
        config_raw = read_trust_bytes(trust._trust_config, "trust config")
        store_raw = read_trust_bytes(trust._federation_store, "federation store")
        parse_trust_config(config_raw, trust._trust_config)
        parse_federation_store(store_raw)
        trust._client_identity()
        return trust

    def certfile_for(self, peer_id: str) -> str | None:
        """Return the first currently configured certificate path.

        Parameters
        ----------
        peer_id : str
            Fleet peer id.

        Returns
        -------
        str | None
            First resolved certificate path, or ``None`` for an absent peer.

        Raises
        ------
        FleetTrustError
            If the current config cannot be read or validated.
        """
        peers = parse_trust_config(
            read_trust_bytes(self._trust_config, "trust config"), self._trust_config
        )
        peer = peers.get(peer_id)
        return None if peer is None else peer.certfiles[0]

    def certfiles_for(self, peer_id: str) -> tuple[str, ...]:
        """Return every currently configured certificate path.

        Parameters
        ----------
        peer_id : str
            Fleet peer id.

        Returns
        -------
        tuple[str, ...]
            Resolved certificate paths, or an empty tuple for an absent peer.

        Raises
        ------
        FleetTrustError
            If the current config cannot be read or validated.
        """
        peers = parse_trust_config(
            read_trust_bytes(self._trust_config, "trust config"), self._trust_config
        )
        peer = peers.get(peer_id)
        return () if peer is None else peer.certfiles

    def snapshot_for(self, peer_id: str) -> TrustSnapshot:
        """Load or reuse one internally consistent peer trust generation.

        Every invocation reads all authoritative inputs. Exact unchanged bytes
        reuse the parsed snapshot. Any read or parse failure is raised; the cache
        is never returned as a fallback for that poll.

        Parameters
        ----------
        peer_id : str
            Fleet peer id selected for the next poll.

        Returns
        -------
        TrustSnapshot
            Validated immutable policy, credential, and certificate material.

        Raises
        ------
        FleetTrustError
            If an input is inaccessible, invalid, revoked, or has no common
            certificate and signing key with the federation policy.
        """
        config_raw = read_trust_bytes(self._trust_config, "trust config")
        peers = parse_trust_config(config_raw, self._trust_config)
        peer = peers.get(peer_id)
        if peer is None:
            raise FleetTrustError(
                f"peer {peer_id!r} is not in the trust config; refusing to follow it"
            )
        if peer.revoked:
            raise FleetTrustError(f"peer {peer_id!r} is revoked in the trust config")

        store_raw = read_trust_bytes(self._federation_store, "federation store")
        certificate_inputs = [
            (Path(certfile), read_trust_bytes(Path(certfile), f"peer {peer_id!r} certificate"))
            for certfile in peer.certfiles
        ]
        client_certificate_pem, client_key_pem = self._client_identity()
        client_identity_inputs = (
            ()
            if client_certificate_pem is None or client_key_pem is None
            else (client_certificate_pem, client_key_pem)
        )
        generation = generation_digest(
            config_raw,
            store_raw,
            *(certificate_raw for _path, certificate_raw in certificate_inputs),
            *client_identity_inputs,
        )
        cached = self._snapshots.get(peer_id)
        if cached is not None and cached.generation == generation:
            return cached

        federation, federation_peers = parse_federation_store(store_raw)
        policy_peer = federation_peers.get(peer.domain_id)
        if policy_peer is None:
            raise FleetTrustError(
                f"peer {peer_id!r} domain {peer.domain_id!r} is absent from the federation store"
            )
        accepted_keys = sorted(set(peer.signing_key_ids) & policy_peer.signing_key_ids)
        if not accepted_keys:
            raise FleetTrustError(
                f"peer {peer_id!r} has no configured signing key accepted by the federation store"
            )
        accepted_certificates: list[tuple[str, str]] = []
        for cert_path, certificate_raw in certificate_inputs:
            certificate_pem, certificate_pin = certificate_material(certificate_raw, cert_path)
            if certificate_pin in policy_peer.certificate_pins:
                accepted_certificates.append((certificate_pem, certificate_pin))
        if not accepted_certificates:
            raise FleetTrustError(
                f"peer {peer_id!r} has no configured certificate accepted by the federation store"
            )

        snapshot = TrustSnapshot(
            generation=generation,
            federation=federation,
            peer=peer,
            certificate_pins=frozenset(pin for _pem, pin in accepted_certificates),
            certificate_pem="".join(pem for pem, _pin in accepted_certificates),
            signing_key_id=accepted_keys[0],
            client_certificate_pem=client_certificate_pem,
            client_key_pem=client_key_pem,
        )
        self._snapshots[peer_id] = snapshot
        return snapshot

    def authorised_snapshot_for(
        self,
        peer_id: str,
        *,
        clock: Callable[[], float] = time.time,
        now: float | None = None,
    ) -> TrustSnapshot:
        """Load one peer snapshot and verify active federation-store policy.

        Re-reads all authoritative inputs and runs Core's multi-hub policy gate
        against the supplied UNIX epoch time so federation-store revocations,
        expiries, and namespace restrictions fail closed on every use.

        Parameters
        ----------
        peer_id : str
            Fleet peer id selected for use.
        clock : Callable[[], float], default=time.time
            UNIX epoch wall clock sampled when ``now`` is omitted.
        now : float | None, default=None
            Explicit finite UNIX epoch timestamp overriding ``clock``.

        Returns
        -------
        TrustSnapshot
            Validated immutable snapshot authorised by the federation store.

        Raises
        ------
        FleetTrustError
            If any trust input is invalid, the clock is non-finite, or the
            federation store revokes, expires, or denies this peer.
        """
        snapshot = self.snapshot_for(peer_id)
        snapshot.require_authorised(clock=clock, now=now)
        return snapshot

    def authoriser_for(self, peer_id: str, clock: Callable[[], float]) -> MultiHubAuthoriser:
        """Return a gate that reloads the selected peer before each decision.

        Parameters
        ----------
        peer_id : str
            Fleet peer id.
        clock : Callable[[], float]
            UNIX epoch clock sampled by the immutable snapshot authoriser.

        Returns
        -------
        MultiHubAuthoriser
            Zero-argument gate that denies invalid live updates.

        Raises
        ------
        FleetTrustError
            If the initial peer snapshot cannot be loaded.
        """
        self.snapshot_for(peer_id)

        def authorise() -> MultiHubAuthorisation:
            return self.snapshot_for(peer_id).authoriser(clock)()

        return authorise
