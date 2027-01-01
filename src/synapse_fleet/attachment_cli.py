# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — attachment fetch command
"""``synapse-fleet attachment fetch``: bring one granted object from a peer hub.

The peer is a configured Fleet peer: its id is the source hub id, and its URI,
token file, client certificate and trust configuration are the ones the sync
daemon and claim forwarding already use. This hub presents ``local_id``, the
recipient the source owner's grant names, and signs its registration with the
configured identity key when there is one.

``--import`` commits the verified object into this hub's own store through the
``local_hub`` configuration, as ``<scope>/<agent>``, before any ``--out`` file is
written.

Exit codes: 0 fetched (or staging discarded), 1 the source did not serve the
object (refused, unavailable or unreachable; the staging is kept for a resume),
2 configuration, licence or local storage failure, 3 the assembled bytes did not
match the object (the staging is discarded), 4 the local hub did not commit the
verified object (the staging is kept and nothing is written to ``--out``).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import ssl
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from synapse_channel.federation_api.attachments import (
    request_attachment,
)

from synapse_fleet.argparse_types import SubParsers
from synapse_fleet.attachment_fetch import (
    AttachmentFetchError,
    AttachmentRead,
    FetchOutcome,
    FetchRequest,
    Importer,
    discard_staging,
    fetch_attachment,
)
from synapse_fleet.attachment_import import (
    commit_to_local_hub,
    local_hub_session,
    read_local_hub_credentials,
)
from synapse_fleet.federation_trust import FederationTrust, FleetTrustError, TrustSnapshot
from synapse_fleet.finite_numbers import finite_number
from synapse_fleet.fleet_config import (
    FleetConfig,
    FleetConfigError,
    PeerConfig,
    load_fleet_config,
    require_secure_local_hub_uri,
)
from synapse_fleet.licence_gate import LicenceError, verify_licence
from synapse_fleet.peer_identity_config import configured_signer
from synapse_fleet.pinned_transport import PinnedTransportError, pinned_ssl_context_from_pem
from synapse_fleet.token_source import TokenFileSource, TokenSourceError

EXIT_FETCHED = 0
EXIT_SOURCE = 1
EXIT_LOCAL = 2
EXIT_INTEGRITY = 3
EXIT_IMPORT = 4

_EXIT_BY_KIND = {
    "source": EXIT_SOURCE,
    "local": EXIT_LOCAL,
    "integrity": EXIT_INTEGRITY,
    "import": EXIT_IMPORT,
}


class AttachmentCommandError(RuntimeError):
    """The command's own arguments or peer selection were refused."""


def configure_attachment_parser(
    commands: SubParsers,
) -> None:
    """Register ``attachment fetch``.

    Parameters
    ----------
    commands : SubParsers
        Top-level fleet subparsers.
    """
    attachment = commands.add_parser(
        "attachment", help="bring attachments a peer hub's owner granted to this hub"
    )
    actions = attachment.add_subparsers(dest="attachment_action", required=True)
    fetch = actions.add_parser(
        "fetch", help="fetch one granted object, verify its digest and record the transfer"
    )
    fetch.add_argument("--config", required=True, help="versioned Fleet configuration")
    fetch.add_argument("--credentials-dir", default=None, help=argparse.SUPPRESS)
    fetch.add_argument("--peer", required=True, help="configured peer id (the source hub id)")
    fetch.add_argument("--scope", required=True, help="the object's project on the source hub")
    fetch.add_argument("--digest", required=True, help="the object's lowercase SHA-256 digest")
    target = fetch.add_mutually_exclusive_group()
    target.add_argument("--out", help="new file for the verified bytes (must not exist)")
    target.add_argument(
        "--discard", action="store_true", help="remove this object's staging instead"
    )
    fetch.add_argument(
        "--import",
        dest="import_object",
        action="store_true",
        help="commit the verified object into this hub's store (needs local_hub)",
    )
    fetch.add_argument(
        "--timeout", type=float, default=10.0, help="seconds for each request to the source"
    )
    fetch.add_argument("--json", action="store_true", help="print one JSON document")


def run_attachment_command(args: argparse.Namespace) -> int:
    """Run ``attachment fetch`` and return its exit code.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``attachment fetch`` arguments.

    Returns
    -------
    int
        See the module docstring.

    Raises
    ------
    AttachmentCommandError
        If the timeout is not a positive finite number, or the options ask for no action
        or for both a discard and an import.
    """
    try:
        if finite_number(args.timeout) is None or args.timeout <= 0:
            raise AttachmentCommandError("--timeout must be a positive finite number")
        if args.discard and args.import_object:
            raise AttachmentCommandError("--discard cannot be combined with --import")
        if not args.discard and args.out is None and not args.import_object:
            raise AttachmentCommandError("one of --out, --import or --discard is required")
        config, peer = _load_peer(args.config, args.credentials_dir, args.peer)
        request = FetchRequest(
            source_hub_id=peer.peer_id,
            local_id=config.local_id,
            scope=args.scope,
            digest=args.digest,
        )
        if args.discard:
            removed = discard_staging(config.state_dir, request)
            _print({"discarded": removed, "digest": args.digest}, as_json=args.json)
            return EXIT_FETCHED
        importer = (
            local_importer(config, request, timeout=args.timeout) if args.import_object else None
        )
        outcome = asyncio.run(
            fetch_attachment(
                request,
                read=peer_reader(config, peer, timeout=args.timeout),
                state_dir=config.state_dir,
                out=Path(args.out) if args.out is not None else None,
                importer=importer,
            )
        )
    except AttachmentFetchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return _EXIT_BY_KIND[exc.kind]
    except (
        AttachmentCommandError,
        FleetConfigError,
        FleetTrustError,
        LicenceError,
        PinnedTransportError,
        TokenSourceError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_LOCAL
    _print(_outcome_document(request, outcome), as_json=args.json)
    return EXIT_FETCHED


def peer_reader(
    config: FleetConfig,
    peer: PeerConfig,
    *,
    timeout: float,
    clock: Callable[[], float] = time.time,
) -> AttachmentRead:
    """Bind Core's peer read to one configured peer, re-checking token and trust per request.

    Parameters
    ----------
    config : FleetConfig
        Validated Fleet configuration (``local_id`` and identity key).
    peer : PeerConfig
        The source peer.
    timeout : float
        Seconds for each request.
    clock : Callable[[], float], default=time.time
        UNIX epoch wall clock sampled for federation-policy enforcement.

    Returns
    -------
    AttachmentRead
        ``read(action, *, scope, digest, offset)``.
    """
    token_source = (
        TokenFileSource(peer.token_file, peer.peer_id) if peer.token_file is not None else None
    )
    signer = configured_signer(config)
    trust: FederationTrust | None = None
    current_generation: str | None = None
    ssl_context: ssl.SSLContext | None = None
    if peer.trust_config is not None and peer.federation_store is not None:
        trust = FederationTrust.load(
            federation_store=peer.federation_store,
            trust_config=peer.trust_config,
            client_certificate_file=peer.client_certificate_file,
            client_key_file=peer.client_key_file,
        )
        initial = trust.authorised_snapshot_for(peer.peer_id, clock=clock)
        current_generation = initial.generation
        ssl_context = _pinned_ssl_context(initial)

    async def read(action: str, *, scope: str, digest: str, offset: int | None) -> dict[str, Any]:
        nonlocal current_generation, ssl_context
        if trust is not None:
            live = trust.authorised_snapshot_for(peer.peer_id, clock=clock)
            if live.generation != current_generation:
                ssl_context = _pinned_ssl_context(live)
                current_generation = live.generation
        token = token_source.read().value if token_source is not None else None
        return await request_attachment(
            action,
            uri=peer.uri,
            local_id=config.local_id,
            source_hub_id=peer.peer_id,
            scope=scope,
            digest=digest,
            offset=offset,
            token=token,
            signer=signer,
            ssl_context=ssl_context,
            timeout=timeout,
        )

    return read


def local_importer(config: FleetConfig, request: FetchRequest, *, timeout: float) -> Importer:
    """Bind the commit into the local hub, reading its credentials before any transfer.

    Parameters
    ----------
    config : FleetConfig
        Validated Fleet configuration with a ``local_hub`` section.
    request : FetchRequest
        The object; its scope selects the committing identity.
    timeout : float
        Seconds for the connection and for each result.

    Returns
    -------
    Importer
        ``importer(part, metadata)`` returning the local commit record.

    Raises
    ------
    AttachmentCommandError
        When the configuration has no ``local_hub`` section.
    FleetConfigError
        When a local-hub credential file is missing, unsafe or malformed, or the
        local hub is a plaintext ``ws://`` endpoint outside loopback.
    """
    local = config.local_hub
    if local is None:
        raise AttachmentCommandError("--import needs a local_hub section in the fleet config")
    require_secure_local_hub_uri(local.uri)
    credentials = read_local_hub_credentials(local)
    identity = local.identity_for(request.scope)

    async def importer(part: Path, metadata: dict[str, Any]) -> dict[str, Any]:
        async with local_hub_session(local, credentials, identity, timeout=timeout) as upload:
            commit = await commit_to_local_hub(
                part, request, metadata, identity=identity, upload=upload
            )
        return commit.to_json()

    return importer


def _pinned_ssl_context(snapshot: TrustSnapshot) -> ssl.SSLContext:
    """Build the peer's pinned TLS context from one validated trust snapshot."""
    return pinned_ssl_context_from_pem(
        snapshot.certificate_pem,
        source=", ".join(snapshot.peer.certfiles),
        client_certificate_pem=snapshot.client_certificate_pem,
        client_key_pem=snapshot.client_key_pem,
    )


def _load_peer(
    config_path: str, credentials_dir: str | None, peer_id: str
) -> tuple[FleetConfig, PeerConfig]:
    """Load the strict config, check the licence and return the selected peer."""
    config = load_fleet_config(config_path, credentials_directory=credentials_dir)
    peer = next((candidate for candidate in config.peers if candidate.peer_id == peer_id), None)
    if peer is None:
        raise AttachmentCommandError(f"fleet config has no peer {peer_id!r}")
    verify_licence(
        config.licence_file,
        config.licence_trust_store,
        required_hubs=len(config.peers) + 1,
    )
    return config, peer


def _outcome_document(request: FetchRequest, outcome: FetchOutcome) -> dict[str, object]:
    """Return the operator document of one fetch, without credentials."""
    return {
        "fetched": True,
        "source_hub_id": request.source_hub_id,
        "scope": request.scope,
        "digest": request.digest,
        "length": outcome.length,
        "media_type": outcome.media_type,
        "chunks": outcome.chunks,
        "resumed_from": outcome.resumed_from,
        "output": str(outcome.out_path) if outcome.out_path is not None else None,
        "local_commit": outcome.local_commit,
        "receipt": str(outcome.receipt_path),
    }


def _print(document: dict[str, object], *, as_json: bool) -> None:
    """Print one document as JSON or as one line."""
    if as_json:
        print(json.dumps(document, sort_keys=True))
        return
    if "fetched" not in document:
        state = "removed" if document["discarded"] else "nothing staged"
        print(f"staging for {document['digest']}: {state}")
        return
    places: list[str] = []
    if document["output"] is not None:
        places.append(f"to {document['output']}")
    commit = document["local_commit"]
    if isinstance(commit, dict):
        places.append(f"into the local hub as {commit['identity']} ({commit['state']})")
    print(
        f"fetched {document['digest']} ({document['length']} bytes, {document['chunks']} chunks, "
        f"resumed from {document['resumed_from']}) {' and '.join(places)}; "
        f"receipt {document['receipt']}"
    )
