# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — `synapse-fleet spend`: reserve, settle and read headroom on a pool owner
"""``synapse-fleet spend``: ask a configured pool owner hub, and keep its revocations.

``reserve``, ``settle`` and ``status`` reach the owner through the peer entry of the versioned
Fleet config, with that peer's pinned TLS trust and client identity, its token file,
and the config's ``identity`` key. The client retries idempotently and recovers a
lost reply by key (:mod:`synapse_fleet.spend_client`).

A reservation needs the config's ``spend`` section (Fleet config version 3): the
revocation store and the operator keys pinned for it. Without that section spend is
disabled and ``reserve`` refuses before it sends anything; ``settle`` and ``status``
still work.

Exit codes:
- ``reserve``: 0 when the grant is admitted *and* usable; 1 when it is refused, or
  admitted but fenced by a recorded revocation; 2 when the owner is unavailable, the
  input is invalid or spend is not configured.
- ``settle``: 0 when settled; 1 when refused; 2 as for ``reserve``.
- ``status --pool ID``: 0 when the owner returned a reading (bound, settled,
  outstanding and headroom; only a grantee hub of the pool gets one); 1 when it
  found nothing to show this hub; 2 as for ``reserve``, including an owner older
  than Core 0.99.49, which refuses the action. A reading holds nothing.

``revocation add --config FLEET.json --file SIGNED.json`` records an owner revocation
that one of the config's pinned keys verifies, in the config's revocation store.
``revocation list --config FLEET.json`` prints the recorded revocations, each verified
again under the pinned keys. Both exit 2 when spend is not configured.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import sys
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, cast

from synapse_channel.federation_api.spend import (
    Connector as SpendConnector,
)

from synapse_fleet.claim_forwarding import RetryPolicy
from synapse_fleet.federation_trust import FederationTrust, FleetTrustError
from synapse_fleet.fleet_config import FleetConfig, FleetConfigError, PeerConfig, load_fleet_config
from synapse_fleet.licence_gate import LicenceError, verify_licence
from synapse_fleet.peer_identity_config import configured_signer
from synapse_fleet.pinned_transport import PinnedTransportError, pinned_connector_from_pem
from synapse_fleet.safe_input_files import UnsafeInputFileError, read_owner_only_file_nofollow
from synapse_fleet.spend_client import (
    ResilientSpendClient,
    SpendOwnerUnavailable,
    spend_connector,
)
from synapse_fleet.spend_revocations import RevocationStore, RevocationStoreError
from synapse_fleet.token_source import TokenFileSource, TokenSourceError

_MAX_DOCUMENT_BYTES = 65_536

_SPEND_NOT_CONFIGURED = (
    "spend is not configured: add a spend section with revocation_store and "
    "revocation_keys (fleet config version 3)"
)


class SpendCommandError(ValueError):
    """The command line or its input files are invalid."""


def configure_spend_parser(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """Register ``synapse-fleet spend``.

    Parameters
    ----------
    commands : argparse._SubParsersAction[argparse.ArgumentParser]
        Root command collection.
    """
    spend = commands.add_parser("spend", help="reserve and settle on a shared-pool owner hub")
    actions = spend.add_subparsers(dest="spend_action", required=True)
    for name, help_text in (
        ("reserve", "reserve on the owner hub; exit 0 only for a usable grant"),
        ("settle", "settle usage on the owner hub"),
        ("status", "read one pool's headroom on its owner hub (a grantee reading; holds nothing)"),
    ):
        action = actions.add_parser(name, help=help_text)
        action.add_argument("--config", required=True, help="versioned Fleet JSON")
        action.add_argument("--credentials-dir", default=None, help=argparse.SUPPRESS)
        action.add_argument("--peer", required=True, help="configured owner peer id")
        if name == "status":
            action.add_argument("--pool", required=True, help="the pool id on the owner hub")
        else:
            action.add_argument("--file", required=True, help="owner-only JSON document")
        action.add_argument("--attempts", type=int, default=3, help="total transport attempts")
        action.add_argument("--initial-backoff", type=float, default=0.5)
        action.add_argument("--timeout", type=float, default=10.0, help="seconds per attempt")
        action.add_argument(
            "--max-clock-skew",
            type=float,
            default=30.0,
            help="seconds before expiry within which a grant is not usable (default: 30)",
        )
    revocation = actions.add_parser("revocation", help="record or list owner revocations")
    revocation_actions = revocation.add_subparsers(dest="revocation_action", required=True)
    add = revocation_actions.add_parser("add", help="record a verified owner revocation")
    listing = revocation_actions.add_parser("list", help="print recorded revocations")
    for parser in (add, listing):
        parser.add_argument("--config", required=True, help="versioned Fleet JSON with spend")
        parser.add_argument("--credentials-dir", default=None, help=argparse.SUPPRESS)
    add.add_argument("--file", required=True, help="the signed revocation (owner-only JSON)")


def _document(path: str) -> Any:
    try:
        raw = read_owner_only_file_nofollow(
            Path(path), label="spend input", max_bytes=_MAX_DOCUMENT_BYTES
        )
        return json.loads(raw)
    except (UnsafeInputFileError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SpendCommandError(f"cannot read {path}: {exc}") from exc


def _object(path: str) -> dict[str, Any]:
    document = _document(path)
    if not isinstance(document, dict):
        raise SpendCommandError(f"{path} must hold a JSON object")
    return cast("dict[str, Any]", document)


def _peer(args: argparse.Namespace) -> tuple[FleetConfig, PeerConfig]:
    config = load_fleet_config(args.config, credentials_directory=args.credentials_dir)
    peer = next((item for item in config.peers if item.peer_id == args.peer), None)
    if peer is None:
        raise SpendCommandError(f"fleet config has no peer {args.peer!r}")
    verify_licence(
        config.licence_file, config.licence_trust_store, required_hubs=len(config.peers) + 1
    )
    return config, peer


def _connector(
    peer: PeerConfig,
    *,
    clock: Callable[[], float] = time.time,
) -> SpendConnector | None:
    if peer.trust_config is None or peer.federation_store is None:
        return None
    trust = FederationTrust.load(
        federation_store=peer.federation_store,
        trust_config=peer.trust_config,
        client_certificate_file=peer.client_certificate_file,
        client_key_file=peer.client_key_file,
    )
    snapshot = trust.authorised_snapshot_for(peer.peer_id, clock=clock)
    current_generation = snapshot.generation
    inner = pinned_connector_from_pem(
        snapshot.certificate_pem,
        source=", ".join(snapshot.peer.certfiles),
        client_certificate_pem=snapshot.client_certificate_pem,
        client_key_pem=snapshot.client_key_pem,
    )

    @asynccontextmanager
    async def _authorised_connect(uri: str) -> AsyncIterator[object]:
        nonlocal current_generation, inner
        live = trust.authorised_snapshot_for(peer.peer_id, clock=clock)
        if live.generation != current_generation:
            inner = pinned_connector_from_pem(
                live.certificate_pem,
                source=", ".join(live.peer.certfiles),
                client_certificate_pem=live.client_certificate_pem,
                client_key_pem=live.client_key_pem,
            )
            current_generation = live.generation
        async with inner(uri) as socket:
            yield socket

    return spend_connector(_authorised_connect)


def revocation_store(config: FleetConfig) -> RevocationStore:
    """Return the config's revocation store, checked against its pinned keys.

    Raises
    ------
    SpendCommandError
        When the config has no ``spend`` section.
    RevocationStoreError
        When the store directory is unsafe.
    """
    if config.spend is None:
        raise SpendCommandError(_SPEND_NOT_CONFIGURED)
    return RevocationStore(config.spend.revocation_store, keys=config.spend.revocation_keys)


def spend_client_for(
    config: FleetConfig,
    peer: PeerConfig,
    *,
    retry: RetryPolicy,
    timeout: float,
    max_clock_skew: float = 30.0,
) -> ResilientSpendClient:
    """Return the spend client that reaches ``peer`` with its configured credentials.

    Parameters
    ----------
    config : FleetConfig
        Validated Fleet configuration (``local_id`` and identity key).
    peer : PeerConfig
        The pool owner. Its peer id is the owner's hub id: a grant is usable only when
        the latest verified revocation of its pool, if any, names that hub.
    retry : RetryPolicy
        Bounded transport retries.
    timeout : float
        Seconds per attempt.
    max_clock_skew : float, optional
        Seconds before expiry within which a grant is not usable.

    Returns
    -------
    ResilientSpendClient
        A client using the peer's token, the identity signer and the pinned connector.
        It reads the config's revocation store again at classification time; without
        the config's ``spend`` section it refuses to reserve.
    """
    store = revocation_store(config) if config.spend is not None else None
    token = (
        TokenFileSource(peer.token_file, peer.peer_id).read().value
        if peer.token_file is not None
        else None
    )
    if store is not None:
        store.load()  # a corrupt store refuses before any request is sent
    return ResilientSpendClient(
        uri=peer.uri,
        local_id=config.local_id,
        owner_hub_id=peer.peer_id,  # a peer's id is its hub id
        connector=_connector(peer),
        signer=configured_signer(config),
        token=token,
        retry=retry,
        # Read and verify the store again at classification time, so a revocation recorded
        # while the reply was delayed still applies.
        revocations=store.load if store is not None else None,
        timeout=timeout,
        max_clock_skew_seconds=max_clock_skew,
    )


def _client(args: argparse.Namespace) -> ResilientSpendClient:
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        raise SpendCommandError("--timeout must be a positive number")
    retry = RetryPolicy(attempts=args.attempts, initial_backoff=args.initial_backoff)
    config, peer = _peer(args)
    return spend_client_for(
        config,
        peer,
        retry=retry,
        timeout=args.timeout,
        max_clock_skew=args.max_clock_skew,
    )


def _run_request(args: argparse.Namespace) -> int:
    try:
        client = _client(args)
        if args.spend_action == "status":
            reading = asyncio.run(client.status(args.pool))
            print(json.dumps(dict(reading), sort_keys=True))
            return 0 if reading.get("found") is True else 1
        document = _object(args.file)
        if args.spend_action == "reserve":
            outcome = asyncio.run(client.reserve(document))
            print(
                json.dumps(
                    {
                        "response": dict(outcome.response),
                        "usable": outcome.usable,
                        "recovered": outcome.recovered,
                        "attempts": outcome.attempts,
                    },
                    sort_keys=True,
                )
            )
            return 0 if outcome.usable else 1
        settled = asyncio.run(client.settle(document))
        print(json.dumps(dict(settled), sort_keys=True))
        return 0 if settled.get("settled") is True else 1
    except SpendOwnerUnavailable as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (
        FleetConfigError,
        FleetTrustError,
        LicenceError,
        PinnedTransportError,
        RevocationStoreError,
        SpendCommandError,
        TokenSourceError,
        ValueError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _run_revocation(args: argparse.Namespace) -> int:
    try:
        config = load_fleet_config(args.config, credentials_directory=args.credentials_dir)
        store = revocation_store(config)
        if args.revocation_action == "add":
            revocation = store.add(_document(args.file))
            print(json.dumps(revocation.body(), sort_keys=True))
        else:
            for item in store.load():
                print(json.dumps(item.body(), sort_keys=True))
    except (FleetConfigError, RevocationStoreError, SpendCommandError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def run_spend_command(args: argparse.Namespace) -> int:
    """Run one ``synapse-fleet spend`` action.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``spend`` arguments.

    Returns
    -------
    int
        The documented exit code.
    """
    if args.spend_action == "revocation":
        return _run_revocation(args)
    return _run_request(args)
