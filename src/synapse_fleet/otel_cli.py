# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — federated OTel export and offline receipt CLI
"""Expose verified Fleet-mirror traces through Core's production OTLP adapter."""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from collections.abc import Callable
from typing import Protocol
from urllib.parse import urlsplit

from synapse_channel.federation_api.evidence import (
    DEFAULT_EXPORT_TIMEOUT,
    DEFAULT_MAX_GRAPH_NODES,
    OtelProjection,
    push_projection,
)

from synapse_fleet.argparse_types import SubParsers
from synapse_fleet.federated_otel import build_federated_otel_projection
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_lock import JournalLockError
from synapse_fleet.otel_export_logs import safe_export_logs
from synapse_fleet.otel_journal import (
    DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    DEFAULT_MAX_STATUS_AGE_SECONDS,
    load_federated_journal,
)
from synapse_fleet.otel_privacy import (
    OTEL_ATTRIBUTE_PROFILE_VALUES,
    OtelAttributeProfile,
    parse_otel_attribute_profile,
)
from synapse_fleet.otel_receipt import ReceiptIntegrityError, build_export_receipt
from synapse_fleet.otel_receipt_io import (
    preflight_export_receipt,
    read_export_receipt,
    write_export_receipt,
)

DEFAULT_FLEET_OTEL_SERVICE_NAME = "synapse-channel-fleet"
"""Default collector resource name for the commercial multi-hub projection."""


class ProjectionPusher(Protocol):
    """Callable contract implemented by Core's OTLP exporter."""

    def __call__(
        self,
        projection: OtelProjection,
        endpoint: str,
        *,
        timeout: float,
    ) -> int:
        """Push ``projection`` and return its exported span count."""
        ...


class OtelExportRefusal(RuntimeError):
    """Carry an explicitly authored OTel command refusal to the operator."""


def configure_otel_parser(
    commands: SubParsers,
) -> None:
    """Register ``otel export`` and ``otel verify``.

    Parameters
    ----------
    commands : SubParsers
        Root Fleet command registry.
    """
    otel = commands.add_parser("otel", help="export verified multi-hub traces over OTLP/HTTP")
    actions = otel.add_subparsers(dest="otel_action", required=True)

    export = actions.add_parser("export", help="sync-safe federated trace push and receipt")
    export.add_argument("--state-dir", required=True, help="stopped or run-once Fleet state")
    export.add_argument("--endpoint", required=True, help="HTTP(S) collector base URL")
    export.add_argument("--receipt", required=True, help="new owner-only export receipt")
    export.add_argument(
        "--service-name",
        default=DEFAULT_FLEET_OTEL_SERVICE_NAME,
        help="service.name of the exported resource (default: %(default)s)",
    )
    export.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_EXPORT_TIMEOUT,
        help="seconds for the request to the collector (default: %(default)s)",
    )
    export.add_argument(
        "--max-nodes",
        type=int,
        default=DEFAULT_MAX_GRAPH_NODES,
        help="most events in the federated graph; more refuse the export (default: %(default)s)",
    )
    export.add_argument(
        "--max-status-age",
        type=float,
        default=DEFAULT_MAX_STATUS_AGE_SECONDS,
        help="oldest daemon status that may be exported, in seconds (default: %(default)s)",
    )
    export.add_argument(
        "--max-clock-skew",
        type=float,
        default=DEFAULT_MAX_CLOCK_SKEW_SECONDS,
        help="largest measured clock skew of a peer, in seconds (default: %(default)s)",
    )
    export.add_argument(
        "--require-federation-link",
        action="store_true",
        help="refuse unless at least one recorded cross-hub edge becomes a span link",
    )
    export.add_argument(
        "--attribute-profile",
        choices=OTEL_ATTRIBUTE_PROFILE_VALUES,
        default=OtelAttributeProfile.STRUCTURAL.value,
        help=(
            "bounded event-span attributes: structural (default, omits "
            "owner/paths/text/worktree) or explicit diagnostic opt-in"
        ),
    )
    export.add_argument(
        "--correlate",
        action="store_true",
        help=(
            "also place each hub's model usage, claim denials and operation records "
            "into their task traces (correlation contract synapse.correlation.v1)"
        ),
    )
    export.add_argument(
        "--live",
        action="store_true",
        help=(
            "read a verified snapshot without acquiring the writer lock so export can "
            "run beside an active sync daemon"
        ),
    )
    export.add_argument(
        "--allow-pruned",
        action="store_true",
        help=(
            "allow exporting the verified retained suffix after journal pruning and "
            "record each hub's pruned_through_seq in the export receipt"
        ),
    )
    export.add_argument("--json", action="store_true", help="render the complete receipt JSON")

    verify = actions.add_parser("verify", help="verify a receipt offline without a collector")
    verify.add_argument("--receipt", required=True, help="owner-only export receipt")
    verify.add_argument(
        "--expect-hub",
        action="append",
        default=None,
        help="exact expected hub set (repeatable)",
    )
    verify.add_argument(
        "--require-federation-link",
        action="store_true",
        help="refuse a receipt that records no cross-hub span link",
    )
    verify.add_argument("--json", action="store_true", help="render the verified receipt JSON")


def collector_trace_endpoint(base: str) -> tuple[str, str]:
    """Validate a collector base and return it with its traces URL.

    Parameters
    ----------
    base : str
        HTTP(S) collector base without credentials, query, fragment, or signal
        suffix.

    Returns
    -------
    tuple[str, str]
        Normalised base and full ``/v1/traces`` endpoint.

    Raises
    ------
    ValueError
        If ``base`` is unsafe or malformed.
    """
    if base != base.strip() or any(character in base for character in ("\r", "\n", "\x00")):
        raise ValueError("collector endpoint contains surrounding or control whitespace")
    parsed = urlsplit(base)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.hostname is None:
        raise ValueError("collector endpoint must be an absolute http(s) base URL")
    try:
        _ = parsed.port
    except ValueError:
        raise ValueError("collector endpoint port is invalid") from None
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("collector endpoint must not embed credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("collector endpoint must not contain a query string or fragment")
    normalised = base.rstrip("/")
    if normalised.endswith(("/v1/traces", "/v1/metrics")):
        raise ValueError("collector endpoint is a base URL; omit the signal suffix")
    return normalised, f"{normalised}/v1/traces"


def run_otel_command(
    args: argparse.Namespace,
    *,
    clock: Callable[[], float] = time.time,
    pusher: ProjectionPusher = push_projection,
) -> int:
    """Run one OTel export or offline verification action.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed OTel arguments.
    clock : Callable[[], float], default=time.time
        UNIX clock used for freshness and post-push receipt time.
    pusher : ProjectionPusher, default=push_projection
        Core's production exporter, injectable for focused tests.

    Returns
    -------
    int
        Zero on success, one for evidence/export failure, or two for invalid
        operator configuration.
    """
    if args.otel_action == "verify":
        return _run_verify(args)
    try:
        return _run_export(args, clock=clock, pusher=pusher)
    except OtelExportRefusal as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except FileExistsError:
        print("error: receipt target already exists", file=sys.stderr)
        return 1
    except (JournalIntegrityError, JournalLockError, ReceiptIntegrityError):
        print("error: federated OTel evidence is invalid or unavailable", file=sys.stderr)
        return 1
    except ValueError:
        print("error: invalid OTel export configuration", file=sys.stderr)
        return 2
    except Exception:
        print("error: federated OTel export could not be completed", file=sys.stderr)
        return 1


def _run_export(
    args: argparse.Namespace,
    *,
    clock: Callable[[], float],
    pusher: ProjectionPusher,
) -> int:
    """Verify, project, push, and publish one receipt."""
    timeout = _positive_finite(args.timeout, "OTLP timeout")
    service_name = str(args.service_name).strip()
    if not service_name:
        raise ValueError("OTel service name must not be blank")
    collector_base, trace_endpoint = collector_trace_endpoint(str(args.endpoint))
    preflight_export_receipt(args.receipt)
    snapshot = load_federated_journal(
        args.state_dir,
        max_nodes=args.max_nodes,
        max_status_age=args.max_status_age,
        max_clock_skew=args.max_clock_skew,
        clock=clock,
        allow_live_reader=bool(getattr(args, "live", False)),
        allow_pruned_window=bool(getattr(args, "allow_pruned", False)),
    )
    attribute_profile = parse_otel_attribute_profile(args.attribute_profile)
    batch = build_federated_otel_projection(
        snapshot.logs(),
        service_name=service_name,
        attribute_profile=attribute_profile,
        correlate=args.correlate,
    )
    if args.require_federation_link and batch.federation_link_count == 0:
        raise OtelExportRefusal("no recorded cross-hub edge became an OTel span link")
    with safe_export_logs():
        exported = pusher(batch.projection, trace_endpoint, timeout=timeout)
    if exported != len(batch.projection.spans):
        raise OtelExportRefusal("Core OTLP exporter returned an inconsistent span count")
    receipt = build_export_receipt(
        snapshot,
        batch,
        generated_at=clock(),
        collector_base=collector_base,
        collector_traces_endpoint=trace_endpoint,
    )
    write_export_receipt(args.receipt, receipt)
    if args.json:
        print(json.dumps(receipt.to_dict(), sort_keys=True))
    else:
        projection = batch.projection
        correlation = (
            f"; correlation={projection.correlation_contract} "
            f"unmatched={projection.uncorrelated_events} "
            f"unreadable={projection.unreadable_events}"
            if projection.correlation_contract
            else ""
        )
        print(
            f"federated OTel export: {receipt.span_count} spans / "
            f"{receipt.trace_count} traces / {receipt.federation_link_count} federation links "
            f"from {len(receipt.hubs)} hubs -> {trace_endpoint}; "
            f"profile={receipt.attribute_profile.value}{correlation}; receipt={args.receipt}"
        )
    return 0


def _run_verify(args: argparse.Namespace) -> int:
    """Verify one receipt and optional cross-hub expectations offline."""
    try:
        receipt = read_export_receipt(args.receipt)
        expected = args.expect_hub
        if expected is not None:
            if len(expected) != len(set(expected)):
                raise OtelExportRefusal("--expect-hub may name each hub only once")
            actual = tuple(hub.hub_id for hub in receipt.hubs)
            if tuple(sorted(expected)) != actual:
                raise OtelExportRefusal("receipt hubs do not match the exact expected set")
        if args.require_federation_link and receipt.federation_link_count == 0:
            raise OtelExportRefusal("receipt proves no cross-hub OTel span link")
    except OtelExportRefusal as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except Exception:
        print("error: OTel receipt verification failed", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(receipt.to_dict(), sort_keys=True))
    else:
        correlation = (
            f" correlation={receipt.correlation_contract} "
            f"correlation_spans={receipt.correlation_span_count}"
            if receipt.correlation_contract
            else ""
        )
        print(
            f"verified federated OTel receipt: hubs={len(receipt.hubs)} "
            f"spans={receipt.span_count} links={receipt.federation_link_count} "
            f"profile={receipt.attribute_profile.value}{correlation} "
            "physical=false visualisation=false"
        )
    return 0


def _positive_finite(value: object, label: str) -> float:
    """Return one positive, finite, non-boolean number."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{label} must be a positive finite number")
    try:
        number = float(value)
    except OverflowError:
        raise ValueError(f"{label} must be a positive finite number") from None
    if not math.isfinite(number) or number <= 0:
        raise ValueError(f"{label} must be a positive finite number")
    return number
