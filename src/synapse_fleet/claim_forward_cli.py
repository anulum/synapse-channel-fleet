# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — claim-forward operator CLI
"""Configure and run claim forwarding without growing the root CLI."""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from synapse_channel.federation_api.claims import (
    ClaimForwardRequest,
    ClaimForwardResult,
    forward_claim,
)

from synapse_fleet.argparse_types import SubParsers
from synapse_fleet.claim_forward_protocol import (
    MAX_FORWARD_JSON_BYTES,
    MAX_FORWARD_JSON_DEPTH,
    ClaimForwardProtocolError,
    _require_json_tree,
    fingerprint_request,
)
from synapse_fleet.claim_forward_status import (
    ForwardStatusCommitAmbiguousError,
    ForwardStatusError,
    read_forward_status,
    record_forward_metrics,
)
from synapse_fleet.claim_forward_transport import CoreForward, PeerClaimTransport
from synapse_fleet.claim_forwarding import (
    ClaimForwardExhausted,
    ResilientClaimForwarder,
    RetryPolicy,
)
from synapse_fleet.federation_trust import FederationTrust, FleetTrustError
from synapse_fleet.fleet_config import FleetConfig, FleetConfigError, PeerConfig, load_fleet_config
from synapse_fleet.json_bounds import JsonDepthError, bounded_json_text
from synapse_fleet.licence_gate import LicenceError, verify_licence
from synapse_fleet.pinned_transport import PinnedTransportError, pinned_connector_from_pem
from synapse_fleet.safe_input_files import UnsafeInputFileError, read_regular_file_nofollow
from synapse_fleet.token_source import TokenFileSource, TokenSourceError

MAX_CLAIM_FILE_BYTES = MAX_FORWARD_JSON_BYTES
"""Maximum claim JSON bytes, matching Core's default inbound frame bound."""

_CLAIM_DEPTH_ERROR = (
    f"claim file exceeds supported JSON nesting ({MAX_FORWARD_JSON_DEPTH}-level JSON depth bound)"
)


class ForwardCommandError(RuntimeError):
    """A forward CLI input is invalid or inaccessible."""


class _DuplicateClaimField(ValueError):
    """Internal signal carrying one duplicate JSON object key."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build one JSON object while refusing ambiguous duplicate keys."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateClaimField(key)
        result[key] = value
    return result


def configure_forward_parser(
    commands: SubParsers,
) -> None:
    """Register ``forward claim`` and ``forward status``.

    Parameters
    ----------
    commands : SubParsers
        Root parser command collection.
    """
    forward = commands.add_parser("forward", help="forward claims to their owning peer hub")
    actions = forward.add_subparsers(dest="forward_action", required=True)

    claim = actions.add_parser("claim", help="ask one configured owner hub to grant a claim")
    claim.add_argument("--config", required=True, help="versioned Fleet JSON")
    claim.add_argument("--credentials-dir", default=None, help=argparse.SUPPRESS)
    claim.add_argument("--peer", required=True, help="configured owner peer id")
    claim.add_argument("--namespace", required=True, help="authoritative claim namespace")
    claim.add_argument("--claimant", required=True, help="agent identity receiving the lease")
    claim.add_argument("--task-id", required=True, help="task id to claim")
    claim.add_argument("--claim-file", required=True, help="JSON claim body (task_id is injected)")
    claim.add_argument("--attempts", type=int, default=3, help="total transport attempts")
    claim.add_argument(
        "--initial-backoff",
        type=float,
        default=0.5,
        help="seconds to wait before the second attempt (default: 0.5)",
    )
    claim.add_argument(
        "--backoff-factor",
        type=float,
        default=2.0,
        help="factor that lengthens each further wait (default: 2)",
    )
    claim.add_argument(
        "--max-backoff",
        type=float,
        default=10.0,
        help="longest wait between two attempts, in seconds (default: 10)",
    )
    claim.add_argument("--timeout", type=float, default=10.0, help="seconds per transport attempt")
    claim.add_argument("--json", action="store_true", help="render verdict and counters as JSON")

    status = actions.add_parser("status", help="show durable claim-forward counters")
    status.add_argument("--state-dir", required=True, help="Fleet state directory")
    status.add_argument("--json", action="store_true", help="render raw JSON")


def _load_claim_body(path: str | Path, task_id: str) -> dict[str, Any]:
    """Read one JSON claim object and bind its authoritative task id."""
    try:
        raw = read_regular_file_nofollow(
            Path(path),
            label="claim file",
            max_bytes=MAX_CLAIM_FILE_BYTES,
        )
    except UnsafeInputFileError as exc:
        raise ForwardCommandError(str(exc)) from None
    try:
        # The protocol counts from zero and permits an empty final container.
        text = bounded_json_text(raw, max_depth=MAX_FORWARD_JSON_DEPTH + 1)
        document: object = json.loads(text, object_pairs_hook=_unique_object)
    except _DuplicateClaimField as exc:
        raise ForwardCommandError(f"claim file repeats JSON field {str(exc)!r}") from None
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ForwardCommandError("claim file is not valid JSON") from None
    except (JsonDepthError, RecursionError):
        raise ForwardCommandError(_CLAIM_DEPTH_ERROR) from None
    if not isinstance(document, dict):
        raise ForwardCommandError("claim file must contain a JSON object")
    claim = cast("dict[str, Any]", document)
    configured_task = claim.get("task_id")
    if configured_task is not None and configured_task != task_id:
        raise ForwardCommandError("claim file task_id does not match --task-id")
    claim["task_id"] = task_id
    _require_json_tree(claim, "claim file")
    return claim


def _find_peer(
    config_path: str, credentials_dir: str | None, peer_id: str
) -> tuple[FleetConfig, PeerConfig]:
    """Load strict config and return the selected unique peer."""
    config = load_fleet_config(config_path, credentials_directory=credentials_dir)
    peer = next((candidate for candidate in config.peers if candidate.peer_id == peer_id), None)
    if peer is None:
        raise ForwardCommandError(f"fleet config has no peer {peer_id!r}")
    verify_licence(
        config.licence_file,
        config.licence_trust_store,
        required_hubs=len(config.peers) + 1,
    )
    return config, peer


def _validate_claim_options(args: argparse.Namespace) -> RetryPolicy:
    """Validate local claim coordinates and timing before external input."""
    for name in ("peer", "namespace", "claimant", "task_id"):
        value = getattr(args, name)
        if not isinstance(value, str) or not value.strip():
            raise ForwardCommandError(f"--{name.replace('_', '-')} must be non-empty")
    policy = RetryPolicy(
        attempts=args.attempts,
        initial_backoff=args.initial_backoff,
        factor=args.backoff_factor,
        max_backoff=args.max_backoff,
    )
    if (
        isinstance(args.timeout, bool)
        or not isinstance(args.timeout, (int, float))
        or not math.isfinite(args.timeout)
        or args.timeout <= 0
    ):
        raise ValueError("timeout must be a positive finite number")
    return policy


def _core_forward_for_peer(
    peer: PeerConfig,
    *,
    clock: Callable[[], float] = time.time,
) -> CoreForward:
    """Return Core forwarding with live federation-policy and pinned TLS checks."""
    if peer.trust_config is None or peer.federation_store is None:
        return forward_claim
    trust = FederationTrust.load(
        federation_store=peer.federation_store,
        trust_config=peer.trust_config,
        client_certificate_file=peer.client_certificate_file,
        client_key_file=peer.client_key_file,
    )
    snapshot = trust.authorised_snapshot_for(peer.peer_id, clock=clock)
    current_generation = snapshot.generation
    connector = pinned_connector_from_pem(
        snapshot.certificate_pem,
        source=", ".join(snapshot.peer.certfiles),
        client_certificate_pem=snapshot.client_certificate_pem,
        client_key_pem=snapshot.client_key_pem,
    )

    async def _authorised_forward(
        request: ClaimForwardRequest, **kwargs: Any
    ) -> ClaimForwardResult:
        nonlocal current_generation, connector
        live = trust.authorised_snapshot_for(peer.peer_id, clock=clock)
        if live.generation != current_generation:
            connector = pinned_connector_from_pem(
                live.certificate_pem,
                source=", ".join(live.peer.certfiles),
                client_certificate_pem=live.client_certificate_pem,
                client_key_pem=live.client_key_pem,
            )
            current_generation = live.generation
        return await forward_claim(request, connector=cast("Any", connector), **kwargs)

    return _authorised_forward


def _result_dict(result: ClaimForwardResult, metrics: dict[str, int]) -> dict[str, object]:
    """Return one stable operator JSON verdict."""
    return {
        "granted": result.granted,
        "task_id": result.task_id,
        "namespace": result.namespace,
        "owner_hub_id": result.owner_hub_id,
        "detail": result.detail,
        "grant": None if result.grant is None else dict(result.grant),
        "counters": metrics,
    }


def _print_result(result: ClaimForwardResult, metrics: dict[str, int], *, as_json: bool) -> None:
    """Render a verdict without any credential/config material."""
    document = _result_dict(result, metrics)
    if as_json:
        print(json.dumps(document, sort_keys=True))
        return
    verdict = "granted" if result.granted else "denied"
    print(
        f"{verdict}: task={result.task_id!r} namespace={result.namespace!r} "
        f"owner_hub={result.owner_hub_id!r} detail={result.detail!r}"
    )
    print("counters: " + " ".join(f"{name}={value}" for name, value in metrics.items()))


def _run_claim(args: argparse.Namespace) -> int:
    """Execute one config-bound claim forward and persist its counter delta."""
    forwarder: ResilientClaimForwarder | None = None
    state_dir: str | None = None
    try:
        retry_policy = _validate_claim_options(args)
        config, peer = _find_peer(args.config, args.credentials_dir, args.peer)
        state_dir = str(config.state_dir)
        claim = _load_claim_body(args.claim_file, args.task_id)
        request = ClaimForwardRequest(
            namespace=args.namespace,
            claimant=args.claimant,
            task_id=args.task_id,
            claim=claim,
        )
        fingerprint_request(request)
        token_source = (
            TokenFileSource(peer.token_file, peer.peer_id) if peer.token_file is not None else None
        )
        transport = PeerClaimTransport(
            peer_id=peer.peer_id,
            uri=peer.uri,
            local_id=config.local_id,
            token_source=token_source,
            timeout=args.timeout,
            core_forward=_core_forward_for_peer(peer),
        )
        forwarder = ResilientClaimForwarder(
            forward=transport,
            policy=retry_policy,
            expected_owner_hub_id=peer.peer_id,
        )
        result = asyncio.run(forwarder.forward_claim(request))
    except ClaimForwardExhausted as exc:
        print(f"error: {exc}", file=sys.stderr)
        result = None
        exit_code = 1
    except (
        ClaimForwardProtocolError,
        FleetConfigError,
        FleetTrustError,
        ForwardCommandError,
        LicenceError,
        PinnedTransportError,
        TokenSourceError,
        ValueError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        result = None
        exit_code = 2
    else:
        exit_code = 0 if result is not None and result.granted else 1

    if forwarder is not None and state_dir is not None:
        metrics = forwarder.metrics.to_dict()
        try:
            record_forward_metrics(state_dir, metrics)
        except ForwardStatusCommitAmbiguousError as exc:
            print(f"warning: {exc}", file=sys.stderr)
        except ForwardStatusError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if result is not None:
            _print_result(result, metrics, as_json=args.json)
    return exit_code


def _run_status(args: argparse.Namespace) -> int:
    """Read and render durable forwarding counters."""
    try:
        status = read_forward_status(args.state_dir)
    except ForwardStatusError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if status is None:
        print("no claim-forward status yet", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(status, sort_keys=True))
    else:
        counters = cast("dict[str, int]", status["counters"])
        print(
            "claim forwarding: " + " ".join(f"{name}={value}" for name, value in counters.items())
        )
    return 0


def run_forward_command(args: argparse.Namespace) -> int:
    """Dispatch one forward subcommand."""
    if args.forward_action == "status":
        return _run_status(args)
    return _run_claim(args)
