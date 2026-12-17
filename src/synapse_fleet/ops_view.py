# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — separate operational checks and a read-only diagnostic export
"""Report each operational check on its own, so a green total can never hide a failure.

Every check has a state — ``ok``, ``failed``, ``unknown`` (no evidence) or
``not_applicable`` — and names the evidence it rests on and how old that
evidence is. The aggregate is ``ok`` only when every check is ``ok`` or
``not_applicable``; any ``failed`` check makes it ``failed``, and otherwise any
``unknown`` check makes it ``unknown``, so missing data is never reported green.

This module covers the checks the daemon's own status snapshot can prove:

- ``daemon_alive``: the snapshot exists, belongs to this ``local_id`` and is not
  older than the allowed age;
- ``authenticated_peer`` (per configured peer): the peer accepted a pull within the
  window and nothing has failed since;
- ``replication_fresh`` (per configured peer): the peer is caught up and was pulled
  within the window.

Earlier failures of a peer — those a later success or a daemon restart ended, kept in
the daemon's status as ``earlier_failures`` — are history, reported as a count on the
peer's authentication check, never as the current state. The diagnostic export is one
owner-only JSON document with a schema, the time, the source label and versions; it
holds states, counts, ids and
times, never tokens, keys, addresses, payload bodies or transcript text; a peer's
last error is kept with every URI replaced by ``<uri>``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from synapse_fleet.fleet_config import FleetConfig
from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory
from synapse_fleet.sync_status import read_status

OK = "ok"
FAILED = "failed"
UNKNOWN = "unknown"
NOT_APPLICABLE = "not_applicable"

SCHEMA = "synapse.fleet.ops.v1"
"""Schema of the diagnostic export."""

DEFAULT_MAX_STATUS_AGE_SECONDS = 300.0
"""Default age after which the daemon's snapshot, or a peer's last pull, is not current."""


_SOURCE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_URI = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s'\"]+")
_BRACKETED_ADDRESS = re.compile(r"\[[0-9A-Fa-f:.]+\](?::\d{1,5})?")
_IP_CANDIDATE = re.compile(r"(?<![\w.:])[0-9A-Fa-f.:]*[.:][0-9A-Fa-f.:]*(?![\w.:])")
_HOST_PORT = re.compile(r"(?<![\w.-])[A-Za-z][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)*:\d{1,5}(?!\w)")
_MAX_DETAIL = 200


def _address_or_text(match: re.Match[str]) -> str:
    """Return ``<address>`` for an IP address (with or without a port), else the text."""
    token = match.group(0)
    host, separator, port = token.rpartition(":")
    candidates = [token]
    if separator and port.isdigit() and "." in host:
        candidates.append(host)
    for candidate in candidates:
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            continue
        return "<address>"
    return token


def redact_detail(text: str | None) -> str | None:
    """Return ``text`` with every URI and network address replaced, for the export.

    URIs become ``<uri>``; IPv4 and IPv6 addresses (bare, bracketed, with or
    without a port) and ``host:port`` pairs become ``<address>``. Pool ids, peer
    ids, states and numbers stay, so the export still says which check failed
    and why, without the endpoints an operator configured.

    Parameters
    ----------
    text : str | None
        A check's detail.

    Returns
    -------
    str | None
        The redacted detail, or ``None`` for no detail.
    """
    if text is None:
        return None
    text = _URI.sub("<uri>", text)
    text = _BRACKETED_ADDRESS.sub("<address>", text)
    text = _IP_CANDIDATE.sub(_address_or_text, text)
    return _HOST_PORT.sub("<address>", text)


@dataclass(frozen=True)
class Check:
    """One operational check and the evidence it rests on.

    Attributes
    ----------
    name : str
        ``daemon_alive``, ``authenticated_peer`` or ``replication_fresh``.
    state : str
        ``ok``, ``failed``, ``unknown`` or ``not_applicable``.
    evidence : str
        Where the state comes from.
    peer_id : str | None, default=None
        The configured peer, for per-peer checks.
    evidence_at : float | None, default=None
        Time of the newest evidence.
    detail : str | None, default=None
        A short operator reason; never a secret or a payload.
    history : int, default=0
        Earlier failures that no longer decide the state.
    subject : str | None, default=None
        The resource the check is about within its peer, such as a spend pool id;
        part of the alert key.
    """

    name: str
    state: str
    evidence: str
    peer_id: str | None = None
    evidence_at: float | None = None
    detail: str | None = None
    history: int = 0
    subject: str | None = None

    @property
    def alert_key(self) -> str | None:
        """Return a key that stays the same while this check stays failed or unknown.

        It covers the check, the peer, the subject (when the check has one) and the
        state, not times or detail text, so a monitor that polls ``ops`` raises one
        alert per condition, not one per poll, and a new key when the condition
        changes. Two pools of one peer failing at once keep two keys. ``ok`` and
        ``not_applicable`` checks have no key.
        """
        if self.state not in (FAILED, UNKNOWN):
            return None
        parts = [self.name, self.peer_id or "", self.state]
        if self.subject is not None:
            parts.append(self.subject)
        identity = "\0".join(parts).encode()
        return hashlib.sha256(identity).hexdigest()[:16]

    def to_dict(self, *, redact: bool = False) -> dict[str, object]:
        """Return the JSON form of the check; ``redact`` strips endpoints from the detail."""
        return {
            "name": self.name,
            "state": self.state,
            "alert_key": self.alert_key,
            "peer_id": self.peer_id,
            "evidence": self.evidence,
            "evidence_at": self.evidence_at,
            "detail": redact_detail(self.detail) if redact else self.detail,
            "history": self.history,
            "subject": self.subject,
        }


def aggregate(checks: Sequence[Check]) -> str:
    """Return ``failed`` if any check failed, else ``unknown`` if any is unknown, else ``ok``."""
    states = {check.state for check in checks}
    if FAILED in states:
        return FAILED
    return UNKNOWN if UNKNOWN in states or not checks else OK


@dataclass(frozen=True)
class OpsReport:
    """Every check for one Fleet daemon at one time."""

    generated_at: float
    local_id: str
    checks: tuple[Check, ...] = field(default_factory=tuple)

    @property
    def state(self) -> str:
        """Return the aggregate state; see :func:`aggregate`."""
        return aggregate(self.checks)

    def to_dict(self, *, redact: bool = False) -> dict[str, object]:
        """Return the JSON form of the report; ``redact`` strips endpoints from every detail."""
        return {
            "generated_at": self.generated_at,
            "local_id": self.local_id,
            "state": self.state,
            "checks": [check.to_dict(redact=redact) for check in self.checks],
        }


def _number(value: object) -> float | None:
    """Return a finite number from the snapshot, or ``None``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if number == number and abs(number) != float("inf") else None


def _detail(value: object) -> str | None:
    """Return a bounded one-line detail with every URI replaced by ``<uri>``."""
    if not isinstance(value, str) or not value:
        return None
    return _URI.sub("<uri>", " ".join(value.split()))[:_MAX_DETAIL]


def _daemon_alive(
    status: Mapping[str, object] | None, local_id: str, *, now: float, max_age: float
) -> Check:
    """Check the daemon's snapshot: present, for this hub, and recent.

    The snapshot and this report read one host's clock, so a snapshot written after
    ``now`` means the clock moved back since: it says nothing about the present,
    as ``doctor`` also rules. A time ``t`` is current when ``now - max_age <= t <= now``.
    """
    if status is None:
        return Check("daemon_alive", UNKNOWN, "status snapshot", detail="no status snapshot")
    written = _number(status.get("written_at"))
    if status.get("local_id") != local_id:
        return Check(
            "daemon_alive",
            FAILED,
            "status snapshot",
            evidence_at=written,
            detail="the snapshot belongs to another local_id",
        )
    if written is not None and written > now:
        return Check(
            "daemon_alive",
            FAILED,
            "status snapshot",
            evidence_at=written,
            detail=f"the snapshot is dated {written - now:.1f} s in the future",
        )
    if written is None or now - written > max_age:
        return Check(
            "daemon_alive",
            FAILED,
            "status snapshot",
            evidence_at=written,
            detail=f"the snapshot is not within {max_age:g} s of now",
        )
    return Check("daemon_alive", OK, "status snapshot", evidence_at=written)


def _peer_rows(status: Mapping[str, object] | None) -> dict[str, Mapping[str, object]]:
    """Return the snapshot's per-peer rows by peer id."""
    if status is None or not isinstance(status.get("peers"), list):
        return {}
    rows = cast("list[object]", status["peers"])
    return {
        str(row["peer_id"]): cast("Mapping[str, object]", row)
        for row in rows
        if isinstance(row, Mapping) and isinstance(row.get("peer_id"), str)
    }


def _peer_checks(
    peer_id: str, row: Mapping[str, object] | None, *, now: float, max_age: float
) -> tuple[Check, Check]:
    """Return the authentication and replication checks of one configured peer."""
    if row is None:
        missing = "the snapshot has no row for this peer"
        return (
            Check("authenticated_peer", UNKNOWN, "peer status", peer_id, detail=missing),
            Check("replication_fresh", UNKNOWN, "peer status", peer_id, detail=missing),
        )
    success = _number(row.get("last_success_at"))
    if success is not None and success > now:
        future = f"the last pull is dated {success - now:.1f} s in the future"
        return (
            Check("authenticated_peer", UNKNOWN, "peer status", peer_id, success, detail=future),
            Check("replication_fresh", UNKNOWN, "peer status", peer_id, success, detail=future),
        )
    failures = row.get("consecutive_failures")
    failing = isinstance(failures, int) and not isinstance(failures, bool) and failures > 0
    recent = success is not None and now - success <= max_age
    error = _detail(row.get("last_error"))
    earlier = row.get("earlier_failures")
    history = earlier if isinstance(earlier, int) and not isinstance(earlier, bool) else 0
    if failing:
        auth = Check(
            "authenticated_peer",
            FAILED,
            "peer status",
            peer_id,
            success,
            detail=error or f"{failures} consecutive failures",
            history=history,
        )
    elif success is None:
        auth = Check("authenticated_peer", UNKNOWN, "peer status", peer_id, detail="no pull yet")
    elif not recent:
        auth = Check(
            "authenticated_peer",
            FAILED,
            "peer status",
            peer_id,
            success,
            detail=f"no successful pull within {max_age:g} s",
            history=history,
        )
    else:
        auth = Check("authenticated_peer", OK, "peer status", peer_id, success, history=history)
    caught_up = row.get("caught_up")
    if failing or (success is not None and not recent):
        fresh_state, why = FAILED, "the last pull is not current"
    elif caught_up is True and recent:
        fresh_state, why = OK, None
    elif caught_up is False:
        fresh_state, why = FAILED, "the peer has events this hub has not pulled"
    else:
        fresh_state, why = UNKNOWN, "no catch-up evidence"
    fresh = Check("replication_fresh", fresh_state, "peer status", peer_id, success, detail=why)
    return auth, fresh


def build_ops_report(
    config: FleetConfig,
    *,
    max_status_age: float = DEFAULT_MAX_STATUS_AGE_SECONDS,
    clock: float | None = None,
) -> OpsReport:
    """Build the status-based checks for every configured peer.

    Parameters
    ----------
    config : FleetConfig
        Validated Fleet configuration (``local_id``, state directory, peers).
    max_status_age : float, default=DEFAULT_MAX_STATUS_AGE_SECONDS
        Seconds after which the snapshot, or a peer's last pull, is not current.
    clock : float | None, default=None
        The evaluation time; the wall clock when omitted.

    Returns
    -------
    OpsReport
        ``daemon_alive`` and, per peer, ``authenticated_peer`` and ``replication_fresh``.

    Raises
    ------
    ValueError
        When ``max_status_age`` is not a positive finite number.
    """
    if not max_status_age > 0 or max_status_age == float("inf"):
        raise ValueError("the maximum status age must be a positive finite number")
    # The time is taken after the read: a snapshot the daemon writes while this
    # report reads it is then never dated after the evaluation time.
    status = read_status(config.state_dir)
    now = time.time() if clock is None else clock
    checks: list[Check] = [_daemon_alive(status, config.local_id, now=now, max_age=max_status_age)]
    rows = _peer_rows(status)
    for peer in config.peers:
        checks.extend(
            _peer_checks(peer.peer_id, rows.get(peer.peer_id), now=now, max_age=max_status_age)
        )
    return OpsReport(generated_at=now, local_id=config.local_id, checks=tuple(checks))


def render_ops(report: OpsReport) -> str:
    """Render the report as operator text, the aggregate first."""
    lines = [f"fleet {report.local_id}: {report.state}"]
    for check in report.checks:
        where = f" {check.peer_id}" if check.peer_id else ""
        reason = f" ({check.detail})" if check.detail else ""
        history = f" [{check.history} earlier failure(s)]" if check.history else ""
        lines.append(f"  {check.state:<14} {check.name}{where}{reason}{history}")
    return "\n".join(lines) + "\n"


def export_ops(
    report: OpsReport,
    output: str | Path,
    *,
    source_id: str,
    state_dir: Path,
    versions: Mapping[str, str],
) -> Path:
    """Write the report as one owner-only diagnostic document outside the state directory.

    Parameters
    ----------
    report : OpsReport
        The report to export.
    output : str | Path
        The export file.
    source_id : str
        Stable operator label, one to 64 ASCII letters, digits, dots, underscores or dashes.
    state_dir : Path
        The Fleet state directory, which the export must stay outside of.
    versions : Mapping[str, str]
        Fleet and Core versions recorded in the document.

    Returns
    -------
    Path
        The written export.

    Raises
    ------
    ValueError
        For an invalid source label or a destination inside the state directory.
    """
    if not _SOURCE_ID.fullmatch(source_id):
        raise ValueError("invalid export source id")
    destination = Path(output).absolute()
    if destination.resolve().is_relative_to(state_dir.resolve()):
        raise ValueError("the export must be outside the Fleet state directory")
    document: dict[str, object] = {
        "schema": SCHEMA,
        "source_id": source_id,
        "versions": dict(versions),
    }
    document.update(report.to_dict(redact=True))
    body = json.dumps(document, allow_nan=False, sort_keys=True, indent=2).encode()
    ensure_owner_directory(destination.parent, label="Fleet ops export directory")
    atomic_replace_bytes(destination, body, label="Fleet ops export")
    return destination
