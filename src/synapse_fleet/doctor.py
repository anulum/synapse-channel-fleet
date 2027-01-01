# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — federation health checks
"""Operator diagnosis of a fleet deployment (``synapse-fleet doctor``).

One bounded pass over the configured peers reporting what an operator
needs before trusting a federation: peer reachability with round-trip
time, cursor lag (mirrored position vs what the peer still holds), local
mirror integrity, staleness of the daemon's status snapshot, TLS
certificate expiry for ``wss://`` peers, when a federation store is
supplied each peering's revocation/expiry state, and — for peers configured
with a health probe — the peer hub's cross-hub forward backlog. Checks
measure and report; they never mutate state and never widen trust.
"""

from __future__ import annotations

import asyncio
import math
import ssl
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from synapse_channel.federation_api.models import (
    FederationRecord,
    StoredEvent,
)
from synapse_channel.federation_api.peers import (
    ClockSkew,
    EventFetcher,
    load_store,
)

from synapse_fleet.finite_numbers import finite_float
from synapse_fleet.forward_backlog import (
    DEFAULT_FORWARD_BACKLOG_WARN_SECONDS,
    ForwardBacklog,
    ForwardBacklogProber,
    forward_backlog_warnings,
)
from synapse_fleet.journal_recovery import JournalReport
from synapse_fleet.journal_snapshot import read_mirror_reports
from synapse_fleet.peer_probe_failure import (
    ProbeFailureKind,
    classify_probe_failure,
    is_name_conflict,
)
from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.wire_compatibility import (
    WireCompatibility,
    capture_or_retain_wire_compatibility,
    recorded_wire_compatibilities,
    wire_compatibility_warnings,
)

DEFAULT_STATUS_AGE_WARN_SECONDS = 300.0
"""Maximum retained daemon status age, in seconds, before a doctor warning."""
CERT_EXPIRY_WARN_DAYS = 30.0
DEFAULT_CLOCK_SKEW_WARN_SECONDS = 2.0
"""Absolute local-minus-peer skew, in seconds, past which the doctor warns.

Federated events merge in ``(ts, hub_id, seq)`` order, so peers whose wall
clocks disagree by more than a couple of seconds make cross-hub ordering
misleading to operators; two seconds is far above healthy NTP discipline and
far below where ordering visibly lies.
"""

_LAG_PROBE_LIMIT = 100

NAME_CONFLICT_RETRY_DELAYS: tuple[float, ...] = (0.1, 0.2, 0.4)
"""Seconds between probe attempts the hub refused as a name conflict.

The doctor presents the daemon's own identity, and a Core hub admits one live
connection per name, so a probe that meets one of the daemon's short pulls is
refused with close 4009. Four attempts across 0.7 s outlast a pull; a refusal
that persists means another connection holds the identity and is reported.
"""

LOCAL_IDENTITY_IN_USE = "local identity held by another connection"
"""Warning for a probe the hub refused on every attempt as a name conflict."""

TlsProber = Callable[[str, int], Awaitable[float | None]]
"""Returns the peer certificate's ``notAfter`` as UNIX seconds, or None."""


@dataclass(frozen=True)
class PeerDiagnosis:
    """Diagnosis of one peer link.

    Attributes
    ----------
    peer_id : str
        Peer identifier.
    reachable : bool
        Whether a bounded probe fetch succeeded.
    rtt_ms : float | None, default=None
        Round-trip time of the probe fetch, when reachable.
    cursor : int, default=0
        Local mirrored position.
    pending_events : int | None, default=None
        Events the peer holds past our cursor, bounded by the probe
        limit (``100`` reported as ``100`` means "at least 100").
    journal_ok : bool, default=True
        Local mirror readable and monotonic.
    tls_not_after : float | None, default=None
        Peer certificate expiry (UNIX seconds) for ``wss://`` peers.
    clock_skew_seconds : float | None, default=None
        Local-minus-peer clock skew measured from the probe connection's
        welcome timestamp; ``None`` when unmeasured.
    wire_compatibility : WireCompatibility | None, default=None
        Current probe negotiation or the last successful daemon observation.
    peering_state : str | None, default=None
        ``active`` / ``revoked`` / ``expired`` / ``unknown-peer`` when a
        federation store was supplied.
    forward_backlog : tuple[ForwardBacklog, ...] | None, default=None
        The peer hub's unanswered cross-hub forwards per destination hub,
        when its health probe reported them.
    forward_backlog_state : str | None, default=None
        ``reported``, ``not-reported`` (a Core older than 0.99.30) or
        ``failed`` for a peer with a health probe; ``None`` without one.
    warnings : tuple[str, ...], default=()
        Human-readable findings that need operator attention.
    error : str | None, default=None
        Bounded failure reason when the peer probe failed.
    failure_kind : ProbeFailureKind | None, default=None
        Transport-metadata classification independent of the safe error text;
        None when the peer probe succeeded.
    """

    peer_id: str
    reachable: bool
    rtt_ms: float | None = None
    cursor: int = 0
    pending_events: int | None = None
    journal_ok: bool = True
    tls_not_after: float | None = None
    clock_skew_seconds: float | None = None
    wire_compatibility: WireCompatibility | None = None
    peering_state: str | None = None
    forward_backlog: tuple[ForwardBacklog, ...] | None = None
    forward_backlog_state: str | None = None
    warnings: tuple[str, ...] = ()
    error: str | None = None
    failure_kind: ProbeFailureKind | None = None


@dataclass(frozen=True)
class DoctorReport:
    """Whole-deployment diagnosis.

    Attributes
    ----------
    local_id : str
        Fleet identity diagnosed.
    generated_at : float
        Wall-clock time of the pass.
    status_age_s : float | None
        Age of the daemon's status snapshot; ``None`` when absent.
    peers : list[PeerDiagnosis], default=field(default_factory=list)
        Per-peer results in link order.
    status_warnings : tuple[str, ...], default=()
        Missing, stale, future-dated, or incorrectly scoped daemon status findings.
    """

    local_id: str
    generated_at: float
    status_age_s: float | None
    peers: list[PeerDiagnosis] = field(default_factory=list)
    status_warnings: tuple[str, ...] = ()

    @property
    def healthy(self) -> bool:
        """Return whether status is current and every probed peer is healthy."""
        return (
            self.status_age_s is not None
            and not self.status_warnings
            and bool(self.peers)
            and all(peer.reachable and not peer.warnings for peer in self.peers)
        )

    def to_dict(self) -> dict[str, object]:
        """Return the JSON-shaped report.

        Returns
        -------
        dict[str, object]
            Stable mapping for serialisation.
        """
        return {
            "local_id": self.local_id,
            "generated_at": self.generated_at,
            "status_age_s": self.status_age_s,
            "status_warnings": list(self.status_warnings),
            "healthy": self.healthy,
            "peers": [
                {
                    "peer_id": p.peer_id,
                    "reachable": p.reachable,
                    "rtt_ms": p.rtt_ms,
                    "cursor": p.cursor,
                    "pending_events": p.pending_events,
                    "journal_ok": p.journal_ok,
                    "tls_not_after": p.tls_not_after,
                    "clock_skew_seconds": p.clock_skew_seconds,
                    "wire_compatibility": (
                        p.wire_compatibility.to_dict() if p.wire_compatibility is not None else None
                    ),
                    "wire_compatibility_age_seconds": (
                        p.wire_compatibility.age_seconds(self.generated_at)
                        if p.wire_compatibility is not None
                        else None
                    ),
                    "peering_state": p.peering_state,
                    "forward_backlog": (
                        None
                        if p.forward_backlog is None
                        else {
                            item.peer_hub: {
                                "pending": item.pending,
                                "oldest_pending_seconds": item.oldest_pending_seconds,
                            }
                            for item in p.forward_backlog
                        }
                    ),
                    "forward_backlog_state": p.forward_backlog_state,
                    "warnings": list(p.warnings),
                    "error": p.error,
                    "failure_kind": p.failure_kind,
                }
                for p in self.peers
            ],
        }


async def default_tls_prober(host: str, port: int) -> float | None:
    """Read a server certificate's ``notAfter`` over a TLS handshake.

    Verifies against the system trust store (the common ``wss://`` +
    public-CA case, e.g. Let's Encrypt): a peer whose certificate is
    publicly trusted yields a clean expiry with no private API. A peer
    presenting a privately pinned certificate not in the system store
    raises, which :func:`diagnose` records as a probe failure — the
    fabric's real trust is the core's pin/mTLS gate, not this check.

    Parameters
    ----------
    host : str
        Server host name (also used for SNI and verification).
    port : int
        TCP port.

    Returns
    -------
    float | None
        ``notAfter`` as UNIX seconds; ``None`` if the certificate carries
        no parsable expiry.
    """
    import asyncio

    context = ssl.create_default_context()
    reader, writer = await asyncio.open_connection(host, port, ssl=context, server_hostname=host)
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        cert = ssl_object.getpeercert()
    finally:
        writer.close()
        await writer.wait_closed()
    return not_after_from_cert(cert)


def not_after_from_cert(cert: dict[str, object] | None) -> float | None:
    """Extract ``notAfter`` (UNIX seconds) from a ``getpeercert`` dict.

    Parameters
    ----------
    cert : dict[str, object] | None
        Certificate mapping as returned by ``SSLSocket.getpeercert``.

    Returns
    -------
    float | None
        Expiry, or ``None`` when the mapping has no ``notAfter``.
    """
    if not cert:
        return None
    not_after = cert.get("notAfter")
    if not isinstance(not_after, str):
        return None
    return ssl.cert_time_to_seconds(not_after)


async def _probe_events(
    fetch: EventFetcher,
    cursor: int,
    *,
    monotonic: Callable[[], float],
    retry_delays: Sequence[float],
) -> tuple[list[StoredEvent], float]:
    """Fetch the peer's pending events, repeating only a name-conflict refusal.

    Parameters
    ----------
    fetch : EventFetcher
        The link's probe fetcher.
    cursor : int
        Local mirrored position.
    monotonic : Callable[[], float]
        Monotonic source; each attempt reads it once before fetching.
    retry_delays : Sequence[float]
        Seconds to wait after each refused attempt; one more attempt follows
        the last delay.

    Returns
    -------
    tuple[list[StoredEvent], float]
        The events and the start of the attempt that returned them, so the
        round-trip time excludes the waits.

    Raises
    ------
    Exception
        The fetch failure itself, at once for any failure other than a name
        conflict, or from the last attempt.
    """
    for delay in retry_delays:
        started = monotonic()
        try:
            return list(await fetch(cursor)), started
        except Exception as exc:
            if not is_name_conflict(exc):
                raise
        await asyncio.sleep(delay)
    started = monotonic()
    return list(await fetch(cursor)), started


def _read_clock(clock: Callable[[], float]) -> float:
    """Return one finite reading of the doctor's wall clock.

    Parameters
    ----------
    clock : Callable[[], float]
        The wall clock to read.

    Returns
    -------
    float
        The reading, in seconds since the epoch.

    Raises
    ------
    ValueError
        If the clock returns a boolean, a non-number or a non-finite number.
    """
    now = clock()
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        raise ValueError("doctor clock must be finite")
    return now


def _peering_state(record: FederationRecord | None, now: float) -> str:
    """Classify one peering record.

    Parameters
    ----------
    record : FederationRecord | None
        Store record for the peer's domain, if any.
    now : float
        Wall-clock time.

    Returns
    -------
    str
        ``active`` / ``revoked`` / ``expired`` / ``unknown-peer``.
    """
    if record is None:
        return "unknown-peer"
    peer = record.peer
    if peer.revoked:
        return "revoked"
    if peer.expires_at is not None and peer.expires_at <= now:
        return "expired"
    return "active"


async def diagnose(
    *,
    local_id: str,
    links: list[PeerLink],
    state_dir: str | Path,
    fetcher_factory: Callable[[PeerLink], EventFetcher],
    federation_store: str | Path | None = None,
    peer_domain_ids: Mapping[str, str] | None = None,
    tls_prober: TlsProber | None = None,
    clock: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
    max_clock_skew_seconds: float = DEFAULT_CLOCK_SKEW_WARN_SECONDS,
    backlog_probers: Mapping[str, ForwardBacklogProber] | None = None,
    max_forward_backlog_age: float = DEFAULT_FORWARD_BACKLOG_WARN_SECONDS,
    max_status_age_seconds: float = DEFAULT_STATUS_AGE_WARN_SECONDS,
    name_conflict_retry_delays: Sequence[float] = NAME_CONFLICT_RETRY_DELAYS,
) -> DoctorReport:
    """Run one bounded diagnosis pass.

    Parameters
    ----------
    local_id : str
        Fleet identity being diagnosed.
    links : list[PeerLink]
        Peers to probe.
    state_dir : str | Path
        Daemon state directory (mirror + status snapshot).
    fetcher_factory : Callable[[PeerLink], EventFetcher]
        Builds the probe fetcher per link (probes use a bounded limit).
    federation_store : str | Path | None, default=None
        Optional federation store file; enables peering-state checks.
    peer_domain_ids : Mapping[str, str] | None, default=None
        Optional validated mapping from Fleet peer aliases to federation
        domain ids. When supplied, a missing alias remains unknown instead of
        being inferred from the URI or silently treated as a domain id.
    tls_prober : TlsProber | None, default=None
        Certificate expiry prober for ``wss://`` peers; defaults to the
        real TLS handshake against the system trust store. Findings from
        that default prober are labelled ``system-CA`` in warnings so they
        cannot be mistaken for pin/mTLS verification failures.
    clock : Callable[[], float], default=time.time
        Wall-clock source.
    monotonic : Callable[[], float], default=time.monotonic
        Monotonic source for RTT measurement.
    max_clock_skew_seconds : float, default=DEFAULT_CLOCK_SKEW_WARN_SECONDS
        Absolute skew past which a measured peer clock draws a warning.
    backlog_probers : Mapping[str, ForwardBacklogProber] | None, default=None
        Health probes keyed by peer id. A peer with a probe reports its
        cross-hub forward backlog; a failed or unsupported probe is a warning.
    max_forward_backlog_age : float, default=DEFAULT_FORWARD_BACKLOG_WARN_SECONDS
        Age, in seconds, of the oldest unanswered forward past which the
        doctor warns.

    max_status_age_seconds : float, default=DEFAULT_STATUS_AGE_WARN_SECONDS
        Finite, nonnegative maximum daemon snapshot age in seconds. Future
        timestamps are always warnings. Fresh status does not prove process liveness.
    name_conflict_retry_delays : Sequence[float], default=NAME_CONFLICT_RETRY_DELAYS
        Finite, nonnegative waits between probe attempts that the hub refused
        as a name conflict (close 4009, reason ``name conflict``). No other
        failure is repeated. A conflict on every attempt is reported as
        :data:`LOCAL_IDENTITY_IN_USE`.

    Returns
    -------
    DoctorReport
        Per-peer diagnosis; never raises for peer-level failures.

    Raises
    ------
    ValueError
        If a clock skew, backlog age, status age or name-conflict retry limit is not
        finite and nonnegative.
    """
    if (
        isinstance(max_clock_skew_seconds, bool)
        or not isinstance(max_clock_skew_seconds, (int, float))
        or not math.isfinite(max_clock_skew_seconds)
        or max_clock_skew_seconds < 0
    ):
        raise ValueError("maximum clock skew must be finite and nonnegative")
    if (
        isinstance(max_forward_backlog_age, bool)
        or not isinstance(max_forward_backlog_age, (int, float))
        or not math.isfinite(max_forward_backlog_age)
        or max_forward_backlog_age < 0
    ):
        raise ValueError("maximum forward backlog age must be finite and nonnegative")
    if (
        isinstance(max_status_age_seconds, bool)
        or not isinstance(max_status_age_seconds, (int, float))
        or not math.isfinite(max_status_age_seconds)
        or max_status_age_seconds < 0
    ):
        raise ValueError("maximum status age must be finite and nonnegative")
    retry_delays = tuple(name_conflict_retry_delays)
    if any(
        isinstance(delay, bool)
        or not isinstance(delay, (int, float))
        or not math.isfinite(delay)
        or delay < 0
        for delay in retry_delays
    ):
        raise ValueError("name-conflict retry delays must be finite and nonnegative")
    now = _read_clock(clock)
    configured_links = tuple(links)
    prober = tls_prober or default_tls_prober
    probe_label = "system-CA " if tls_prober is None else ""

    records: dict[str, FederationRecord] | None = None
    if federation_store is not None:
        records = load_store(federation_store)

    # The status and every local mirror come from one held state root, with no lease.
    mirror = read_mirror_reports(state_dir, tuple(link.peer_id for link in configured_links))
    snapshot = mirror.status
    # The status age is measured on a clock read after the snapshot: one the daemon
    # writes during the read is then never dated in the future.
    status_now = _read_clock(clock)
    status_age: float | None = None
    status_warnings: list[str] = []
    if snapshot is None:
        status_warnings.append("daemon status missing")
    else:
        written_at = finite_float(snapshot.get("written_at"))
        if written_at is not None:
            status_age = status_now - written_at
            if status_age < 0:
                status_warnings.append("daemon status timestamp is in the future")
            elif status_age > max_status_age_seconds:
                status_warnings.append(
                    f"daemon status stale: {status_age:.1f}s exceeds {max_status_age_seconds:.1f}s"
                )
        else:
            status_warnings.append("daemon status timestamp unavailable")
        if snapshot.get("local_id") != local_id:
            status_warnings.append("daemon status local_id disagrees with diagnosis")
    if not configured_links:
        status_warnings.append("no peers configured for diagnosis")
    recorded_wire = recorded_wire_compatibilities(snapshot)

    local_mirrors: Mapping[str, JournalReport] | None = mirror.reports

    diagnoses: list[PeerDiagnosis] = []
    for link in configured_links:
        warnings: list[str] = []
        error: str | None = None
        failure_kind: ProbeFailureKind | None = None

        cursor = 0
        local_mirror = None if local_mirrors is None else local_mirrors[link.peer_id]
        journal_ok = local_mirror is not None and local_mirror.healthy
        if local_mirror is not None:
            cursor = local_mirror.cursor or 0
        if not journal_ok:
            warnings.append("local mirror corrupt")

        reachable = False
        rtt_ms: float | None = None
        pending: int | None = None
        clock_skew_seconds: float | None = None
        wire_compatibility = recorded_wire.get(link.peer_id)
        try:
            fetch = fetcher_factory(link)
            events, started = await _probe_events(
                fetch, cursor, monotonic=monotonic, retry_delays=retry_delays
            )
        except Exception as exc:
            failure_kind = classify_probe_failure(exc)
            error = (
                "Peer authentication failed."
                if failure_kind == "authentication"
                else "Peer probe failed."
            )
            warnings.append(LOCAL_IDENTITY_IN_USE if is_name_conflict(exc) else "peer unreachable")
        else:
            reachable = True
            rtt_ms = (monotonic() - started) * 1000.0
            pending = len(events)
            observed_skew = getattr(fetch, "last_clock_skew", None)
            if isinstance(observed_skew, ClockSkew):
                clock_skew_seconds = observed_skew.seconds
                if abs(clock_skew_seconds) > max_clock_skew_seconds:
                    warnings.append(
                        f"clock skew {clock_skew_seconds:+.1f}s exceeds "
                        f"±{max_clock_skew_seconds:.1f}s"
                    )
            wire_compatibility = capture_or_retain_wire_compatibility(
                fetch, now, wire_compatibility
            )
            if pending >= _LAG_PROBE_LIMIT:
                warnings.append(f"cursor lag at least {pending} events")
            elif pending > 0:
                warnings.append(f"cursor lag {pending} events")
        warnings.extend(wire_compatibility_warnings(wire_compatibility))

        tls_not_after: float | None = None
        parsed = urlparse(link.uri)
        if parsed.scheme == "wss" and parsed.hostname:
            try:
                tls_not_after = await prober(parsed.hostname, parsed.port or 443)
            except Exception:
                warnings.append(f"{probe_label}tls probe failed")
            else:
                if tls_not_after is not None:
                    days_left = (tls_not_after - now) / 86400.0
                    if days_left < 0:
                        warnings.append(f"{probe_label}tls certificate EXPIRED")
                    elif days_left < CERT_EXPIRY_WARN_DAYS:
                        warnings.append(
                            f"{probe_label}tls certificate expires in {days_left:.1f} days"
                        )

        forward_backlog: tuple[ForwardBacklog, ...] | None = None
        forward_backlog_state: str | None = None
        backlog_prober = None if backlog_probers is None else backlog_probers.get(link.peer_id)
        if backlog_prober is not None:
            try:
                forward_backlog = await backlog_prober()
            except Exception:
                forward_backlog_state = "failed"
                warnings.append("forward backlog unavailable")
            else:
                if forward_backlog is None:
                    forward_backlog_state = "not-reported"
                    warnings.append("forward backlog not reported: peer Core predates 0.99.30")
                else:
                    forward_backlog_state = "reported"
                    warnings.extend(
                        forward_backlog_warnings(
                            forward_backlog, max_age_seconds=max_forward_backlog_age
                        )
                    )

        peering_state: str | None = None
        if records is not None:
            domain_id = (
                link.peer_id if peer_domain_ids is None else peer_domain_ids.get(link.peer_id)
            )
            record = None if domain_id is None else records.get(domain_id)
            peering_state = _peering_state(record, now)
            if peering_state != "active":
                warnings.append(f"peering {peering_state}")

        diagnoses.append(
            PeerDiagnosis(
                peer_id=link.peer_id,
                reachable=reachable,
                rtt_ms=rtt_ms,
                cursor=cursor,
                pending_events=pending,
                journal_ok=journal_ok,
                tls_not_after=tls_not_after,
                clock_skew_seconds=clock_skew_seconds,
                wire_compatibility=wire_compatibility,
                peering_state=peering_state,
                forward_backlog=forward_backlog,
                forward_backlog_state=forward_backlog_state,
                warnings=tuple(warnings),
                error=error,
                failure_kind=failure_kind,
            )
        )

    return DoctorReport(
        local_id=local_id,
        generated_at=now,
        status_age_s=status_age,
        peers=diagnoses,
        status_warnings=tuple(status_warnings),
    )
