# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the doctor health checks
"""Diagnosis over injected probes, real journal/store files."""

from __future__ import annotations

import asyncio
import json
import ssl
import subprocess
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TypedDict

import pytest
from synapse_channel.core.federation import FederationPeer
from synapse_channel.core.federation_store import (
    FederationRecord,
    PeerProvenance,
    save_store,
)
from synapse_channel.core.multihub_follower import EventFetcher
from synapse_channel.core.persistence import StoredEvent
from synapse_channel.core.protocol import WIRE_PROTOCOL_VERSION, negotiate_protocol_version
from typing_extensions import Unpack

from synapse_fleet import doctor, journal_snapshot
from synapse_fleet.doctor import (
    CERT_EXPIRY_WARN_DAYS,
    DoctorReport,
    TlsProber,
    default_tls_prober,
    diagnose,
    not_after_from_cert,
)
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal
from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus, write_status
from synapse_fleet.wire_compatibility import WireCompatibility


class DiagnosisOptions(TypedDict, total=False):
    """Typed optional overrides for the existing doctor regression fixtures."""

    local_id: str
    links: list[PeerLink]
    state_dir: str | Path
    fetcher_factory: Callable[[PeerLink], EventFetcher]
    federation_store: str | Path | None
    peer_domain_ids: Mapping[str, str] | None
    tls_prober: TlsProber | None
    clock: Callable[[], float]
    monotonic: Callable[[], float]


NOW = 1_000_000.0


def _event(seq: int) -> StoredEvent:
    return StoredEvent(seq=seq, ts=1000.0 + seq, kind="task_update", payload={"n": seq})


def _reachable_fetcher(pending: int) -> Callable[[PeerLink], EventFetcher]:
    async def fetch(after_seq: int) -> list[StoredEvent]:
        return [_event(after_seq + i + 1) for i in range(pending)]

    return lambda _link: fetch


def _unreachable_fetcher() -> Callable[[PeerLink], EventFetcher]:
    async def fetch(after_seq: int) -> list[StoredEvent]:
        raise ConnectionError("refused")

    return lambda _link: fetch


def _links(uri: str = "ws://peer:8876") -> list[PeerLink]:
    return [PeerLink(peer_id="hub-b", uri=uri)]


async def _diagnose(tmp_path: Path, **kwargs: Unpack[DiagnosisOptions]) -> DoctorReport:
    kwargs.setdefault("local_id", "fleet-a")
    kwargs.setdefault("links", _links())
    kwargs.setdefault("state_dir", str(tmp_path / "state"))
    kwargs.setdefault("clock", lambda: NOW)
    kwargs.setdefault("monotonic", iter([0.0, 0.05]).__next__)
    return await diagnose(**kwargs)


async def test_healthy_peer_no_lag(tmp_path: Path) -> None:
    """Require fresh status and an empty peer backlog to report healthy."""
    write_status(tmp_path / "state", SyncStatus("fleet-a", NOW, [PeerSyncStatus("hub-b", 0)]))
    report = await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(0))
    peer = report.peers[0]
    assert peer.reachable is True
    assert peer.rtt_ms == pytest.approx(50.0)
    assert peer.pending_events == 0
    assert peer.warnings == ()
    assert report.healthy is True


async def test_cursor_lag_is_warned(tmp_path: Path) -> None:
    """Report pending mirrored events as cursor lag and unhealthy readiness."""
    report = await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(4))
    assert "cursor lag 4 events" in report.peers[0].warnings
    assert report.healthy is False


async def test_large_lag_reports_at_least(tmp_path: Path) -> None:
    """Mark a full bounded page as a lower bound on outstanding events."""
    report = await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(100))
    assert "cursor lag at least 100 events" in report.peers[0].warnings


async def test_unreachable_peer_is_flagged(tmp_path: Path) -> None:
    """Keep failed connectivity explicit without exposing the caught exception."""
    report = await _diagnose(tmp_path, fetcher_factory=_unreachable_fetcher())
    peer = report.peers[0]
    assert peer.reachable is False
    assert peer.error is not None
    assert peer.error == "Peer probe failed."
    assert "peer unreachable" in peer.warnings


async def test_corrupt_mirror_is_flagged(tmp_path: Path) -> None:
    """Retain the corrupt-mirror finding when a peer can otherwise be reached."""
    journal = PeerJournal(tmp_path / "state")
    journal.append_events("hub-b", [_event(1)])
    (tmp_path / "state" / "journal" / "hub-b.jsonl").write_text("garbage\n")
    report = await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(0))
    assert report.peers[0].journal_ok is False
    assert any("mirror corrupt" in w for w in report.peers[0].warnings)


async def test_unreadable_mirror_inventory_flags_every_peer_and_keeps_the_status(
    tmp_path: Path,
) -> None:
    """An invalid retained name fails every local mirror but still measures the status."""
    state = tmp_path / "state"
    PeerJournal(state).append_events("hub-b", [_event(1)])
    write_status(state, SyncStatus("fleet-a", NOW - 30.0, [PeerSyncStatus("hub-b", 1)]))
    invalid = state / "cursor" / "-invalid.cursor"
    invalid.write_bytes(b"0")
    invalid.chmod(0o600)
    before = {path: path.read_bytes() for path in state.rglob("*") if path.is_file()}
    links = [
        PeerLink(peer_id="hub-b", uri="ws://peer:8876"),
        PeerLink(peer_id="hub-c", uri="ws://other:8876"),
    ]
    report = await _diagnose(
        tmp_path,
        links=links,
        fetcher_factory=_reachable_fetcher(0),
        monotonic=iter([0.0, 0.05, 0.1, 0.15]).__next__,
    )
    assert [peer.journal_ok for peer in report.peers] == [False, False]
    assert all("local mirror corrupt" in peer.warnings for peer in report.peers)
    assert report.status_age_s == pytest.approx(30.0)
    assert {path: path.read_bytes() for path in state.rglob("*") if path.is_file()} == before


async def test_status_age_reported(tmp_path: Path) -> None:
    """Measure diagnosis age from the original persisted status timestamp."""
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    write_status(
        state,
        SyncStatus(
            local_id="fleet-a",
            written_at=NOW - 120.0,
            peers=[PeerSyncStatus(peer_id="hub-b", cursor=0)],
        ),
    )
    report = await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(0))
    assert report.status_age_s == pytest.approx(120.0)


async def test_no_status_snapshot_age_is_none(tmp_path: Path) -> None:
    """Represent missing daemon status without inventing an observation age."""
    report = await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(0))
    assert report.status_age_s is None


async def test_status_snapshot_without_numeric_written_at_has_no_age(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep an unmeasured status age absent rather than guessing a timestamp."""
    monkeypatch.setattr(
        journal_snapshot,
        "read_status_at",
        lambda _root: {"local_id": "fleet-a", "written_at": "unknown", "peers": []},
    )
    (tmp_path / "state").mkdir(mode=0o700)

    report = await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(0))

    assert report.status_age_s is None


async def test_malformed_status_written_at_is_refused(tmp_path: Path) -> None:
    """Refuse a persisted nonnumeric status timestamp before diagnosis proceeds."""
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    status_path = state / "status.json"
    status_path.write_text('{"local_id": "fleet-a", "written_at": "soon", "peers": []}')
    status_path.chmod(0o600)
    with pytest.raises(JournalIntegrityError, match="finite written_at"):
        await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(0))


@pytest.mark.parametrize(
    "peers",
    [
        "not-a-peer-list",
        [
            None,
            {
                "peer_id": 7,
                "wire_compatibility": {
                    "local_version": 2,
                    "peer_version": 2,
                    "effective_version": 2,
                    "warning": None,
                    "observed_at": NOW,
                },
            },
            {"peer_id": "hub-b", "wire_compatibility": {"local_version": "two"}},
        ],
    ],
)
async def test_malformed_recorded_wire_status_is_refused(tmp_path: Path, peers: object) -> None:
    """Reject malformed peer arrays and wire observations in durable status."""
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    status_path = state / "status.json"
    status_path.write_text(json.dumps({"local_id": "fleet-a", "written_at": NOW, "peers": peers}))
    status_path.chmod(0o600)

    with pytest.raises(JournalIntegrityError, match="peer array|must be an object"):
        await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(0))


async def test_tls_prober_returning_no_expiry_adds_no_warning(tmp_path: Path) -> None:
    """Leave expiry unknown when a successful probe supplies no certificate date."""

    async def prober(host: str, port: int) -> float | None:
        return None

    report = await _diagnose(
        tmp_path,
        links=_links("wss://peer.example:8876"),
        fetcher_factory=_reachable_fetcher(0),
        tls_prober=prober,
        monotonic=iter([0.0, 0.01]).__next__,
    )
    peer = report.peers[0]
    assert peer.tls_not_after is None
    assert peer.warnings == ()


async def test_tls_expiry_within_window_is_warned(tmp_path: Path) -> None:
    """Warn when the peer certificate expires inside the configured warning window."""
    soon = NOW + 5 * 86400.0

    async def prober(host: str, port: int) -> float | None:
        return soon

    report = await _diagnose(
        tmp_path,
        links=_links("wss://peer.example:8876"),
        fetcher_factory=_reachable_fetcher(0),
        tls_prober=prober,
        monotonic=iter([0.0, 0.01]).__next__,
    )
    peer = report.peers[0]
    assert peer.tls_not_after == soon
    assert any("expires in" in w for w in peer.warnings)


async def test_tls_expired_certificate_is_warned(tmp_path: Path) -> None:
    """Flag a certificate whose expiry precedes the diagnosis clock."""

    async def prober(host: str, port: int) -> float | None:
        return NOW - 86400.0

    report = await _diagnose(
        tmp_path,
        links=_links("wss://peer.example:8876"),
        fetcher_factory=_reachable_fetcher(0),
        tls_prober=prober,
        monotonic=iter([0.0, 0.01]).__next__,
    )
    assert "tls certificate EXPIRED" in report.peers[0].warnings


async def test_tls_healthy_certificate_no_warning(tmp_path: Path) -> None:
    """Avoid an expiry warning for a certificate outside the warning window."""

    async def prober(host: str, port: int) -> float | None:
        return NOW + (CERT_EXPIRY_WARN_DAYS + 100) * 86400.0

    report = await _diagnose(
        tmp_path,
        links=_links("wss://peer.example:8876"),
        fetcher_factory=_reachable_fetcher(0),
        tls_prober=prober,
        monotonic=iter([0.0, 0.01]).__next__,
    )
    assert report.peers[0].warnings == ()


async def test_tls_probe_failure_is_tolerated(tmp_path: Path) -> None:
    """Retain a TLS failure finding while completing the other peer checks."""

    async def prober(host: str, port: int) -> float | None:
        raise TimeoutError("no route")

    report = await _diagnose(
        tmp_path,
        links=_links("wss://peer.example:8876"),
        fetcher_factory=_reachable_fetcher(0),
        tls_prober=prober,
        monotonic=iter([0.0, 0.01]).__next__,
    )
    assert any("tls probe failed" in w for w in report.peers[0].warnings)


async def test_default_tls_probe_failure_is_labelled_system_ca(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Distinguish a system-CA TLS failure from a configured pin failure."""

    async def prober(host: str, port: int) -> float | None:
        raise TimeoutError("no route")

    monkeypatch.setattr(doctor, "default_tls_prober", prober)
    report = await _diagnose(
        tmp_path,
        links=_links("wss://peer.example:8876"),
        fetcher_factory=_reachable_fetcher(0),
        monotonic=iter([0.0, 0.01]).__next__,
    )
    assert any("system-CA tls probe failed" in w for w in report.peers[0].warnings)


async def test_default_tls_probe_expiry_is_labelled_system_ca(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Attribute an imminent expiry warning to the default system-CA probe."""
    soon = NOW + 5 * 86400.0

    async def prober(host: str, port: int) -> float | None:
        return soon

    monkeypatch.setattr(doctor, "default_tls_prober", prober)
    report = await _diagnose(
        tmp_path,
        links=_links("wss://peer.example:8876"),
        fetcher_factory=_reachable_fetcher(0),
        monotonic=iter([0.0, 0.01]).__next__,
    )
    assert any("system-CA tls certificate expires in" in w for w in report.peers[0].warnings)


async def test_default_tls_probe_expired_certificate_is_labelled_system_ca(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Attribute an expired certificate finding to the default system-CA probe."""

    async def prober(host: str, port: int) -> float | None:
        return NOW - 86400.0

    monkeypatch.setattr(doctor, "default_tls_prober", prober)
    report = await _diagnose(
        tmp_path,
        links=_links("wss://peer.example:8876"),
        fetcher_factory=_reachable_fetcher(0),
        monotonic=iter([0.0, 0.01]).__next__,
    )
    assert "system-CA tls certificate EXPIRED" in report.peers[0].warnings


def _store(tmp_path: Path, *, revoked: bool = False, expires_at: float | None = None) -> str:
    peer = FederationPeer(domain_id="hub-b", revoked=revoked, expires_at=expires_at)
    record = FederationRecord(
        peer=peer,
        provenance=PeerProvenance(source="test", imported_at=NOW, confirmed_by="op"),
    )
    path = tmp_path / "federation.json"
    save_store(path, [record])
    return str(path)


async def test_active_peering_is_healthy(tmp_path: Path) -> None:
    """Keep a confirmed unrevoked peering active at the diagnosis clock."""
    write_status(tmp_path / "state", SyncStatus("fleet-a", NOW, [PeerSyncStatus("hub-b", 0)]))
    store = _store(tmp_path, expires_at=NOW + 86400.0)
    report = await _diagnose(
        tmp_path, fetcher_factory=_reachable_fetcher(0), federation_store=store
    )
    assert report.peers[0].peering_state == "active"
    assert report.healthy is True


async def test_revoked_peering_is_warned(tmp_path: Path) -> None:
    """Warn when the confirmed peering is explicitly revoked."""
    store = _store(tmp_path, revoked=True)
    report = await _diagnose(
        tmp_path, fetcher_factory=_reachable_fetcher(0), federation_store=store
    )
    assert report.peers[0].peering_state == "revoked"
    assert "peering revoked" in report.peers[0].warnings


async def test_expired_peering_is_warned(tmp_path: Path) -> None:
    """Reject a confirmed peering after its declared expiry."""
    store = _store(tmp_path, expires_at=NOW - 1.0)
    report = await _diagnose(
        tmp_path, fetcher_factory=_reachable_fetcher(0), federation_store=store
    )
    assert report.peers[0].peering_state == "expired"


async def test_unknown_peer_in_store_is_warned(tmp_path: Path) -> None:
    """Keep a peer absent from the confirmed store explicitly unknown."""
    store = _store(tmp_path, expires_at=NOW + 86400.0)
    report = await _diagnose(
        tmp_path,
        links=[PeerLink(peer_id="hub-z", uri="ws://z:8876")],
        fetcher_factory=_reachable_fetcher(0),
        federation_store=store,
    )
    assert report.peers[0].peering_state == "unknown-peer"


@pytest.mark.parametrize(
    ("revoked", "expires_at", "expected"),
    [
        (False, NOW + 86400.0, "active"),
        (True, None, "revoked"),
        (False, NOW - 1.0, "expired"),
    ],
)
async def test_peering_state_uses_validated_alias_to_domain_mapping(
    tmp_path: Path, revoked: bool, expires_at: float | None, expected: str
) -> None:
    """Look up federation state by the validated domain rather than its Fleet alias."""
    store = _store(tmp_path, revoked=revoked, expires_at=expires_at)
    report = await _diagnose(
        tmp_path,
        links=[PeerLink(peer_id="operator-alias", uri="ws://peer:8876")],
        fetcher_factory=_reachable_fetcher(0),
        federation_store=store,
        peer_domain_ids={"operator-alias": "hub-b"},
    )
    assert report.peers[0].peering_state == expected


async def test_explicit_domain_mapping_does_not_fallback_for_missing_alias(tmp_path: Path) -> None:
    """Refuse to infer a domain when the validated alias mapping lacks the peer."""
    store = _store(tmp_path, expires_at=NOW + 86400.0)
    report = await _diagnose(
        tmp_path,
        fetcher_factory=_reachable_fetcher(0),
        federation_store=store,
        peer_domain_ids={},
    )
    assert report.peers[0].peering_state == "unknown-peer"


def test_not_after_from_cert_parses_and_tolerates_missing() -> None:
    """Parse the public certificate expiry and preserve absent dates as unknown."""
    assert not_after_from_cert({"notAfter": "Oct  1 14:26:21 2026 GMT"}) == pytest.approx(
        1790864781.0
    )
    assert not_after_from_cert(None) is None
    assert not_after_from_cert({}) is None
    assert not_after_from_cert({"subject": ()}) is None


@pytest.mark.integration
async def test_default_tls_prober_reads_live_certificate() -> None:
    """Read a real remote certificate expiry when the integration endpoint is available."""
    import socket

    try:
        expiry = await default_tls_prober("portal.remanentia.com", 443)
    except (OSError, socket.gaierror):
        pytest.skip("no network to the live portal endpoint")
    assert expiry is not None and expiry > 0


async def test_default_tls_prober_reads_a_local_trusted_certificate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exercise the default prober through a real loopback TLS handshake."""
    certificate = tmp_path / "doctor.pem"
    key = tmp_path / "doctor.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-keyout",
            str(key),
            "-out",
            str(certificate),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certificate, key)
    client_context = ssl.create_default_context(cafile=str(certificate))
    monkeypatch.setattr(ssl, "create_default_context", lambda: client_context)

    async def close_connection(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(close_connection, "127.0.0.1", 0, ssl=server_context)
    try:
        port = server.sockets[0].getsockname()[1]
        expiry = await default_tls_prober("127.0.0.1", port)
    finally:
        server.close()
        await server.wait_closed()

    assert expiry is not None and expiry > 0


async def test_report_serialises_to_dict(tmp_path: Path) -> None:
    """Preserve Fleet identity, health and peer coordinates in the public JSON report."""
    write_status(tmp_path / "state", SyncStatus("fleet-a", NOW, [PeerSyncStatus("hub-b", 0)]))
    report = await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(0))
    payload = json.loads(json.dumps(report.to_dict()))
    assert payload["local_id"] == "fleet-a"
    assert payload["healthy"] is True
    assert payload["peers"][0]["peer_id"] == "hub-b"


class _SkewProbeFetch:
    """Probe fetcher object mirroring the core transport's skew attribute."""

    def __init__(self, seconds: float) -> None:
        from synapse_channel.core.clock_skew import ClockSkew

        self.last_clock_skew = ClockSkew(
            peer_timestamp=1000.0 - seconds, observed_at=1000.0, seconds=seconds
        )

    async def __call__(self, after_seq: int) -> list[StoredEvent]:
        return []


class _NegotiatedProbeFetch:
    """Probe carrying Core's negotiate-down result through the doctor path."""

    def __init__(self, peer_version: int | None) -> None:
        self.last_protocol_negotiation = negotiate_protocol_version(peer_version)

    async def __call__(self, _after_seq: int) -> list[StoredEvent]:
        return []


@pytest.mark.parametrize(
    ("peer_version", "effective_version", "warning_fragment"),
    [
        (WIRE_PROTOCOL_VERSION, WIRE_PROTOCOL_VERSION, None),
        (None, 1, "did not advertise"),
        (1, 1, "older than local"),
        (WIRE_PROTOCOL_VERSION + 1, WIRE_PROTOCOL_VERSION, "newer than local"),
    ],
)
async def test_doctor_reports_wire_compatibility_without_transport_failure(
    tmp_path: Path, peer_version: int | None, effective_version: int, warning_fragment: str | None
) -> None:
    """Record negotiation warnings separately from successful peer connectivity."""
    write_status(tmp_path / "state", SyncStatus("fleet-a", NOW, [PeerSyncStatus("hub-b", 0)]))
    fetch = _NegotiatedProbeFetch(peer_version)
    report = await _diagnose(tmp_path, fetcher_factory=lambda _link: fetch)

    peer = report.peers[0]
    assert peer.reachable is True
    assert peer.error is None
    assert peer.wire_compatibility is not None
    assert peer.wire_compatibility.local_version == WIRE_PROTOCOL_VERSION
    assert peer.wire_compatibility.peer_version == peer_version
    assert peer.wire_compatibility.effective_version == effective_version
    payload = json.loads(json.dumps(report.to_dict()))["peers"][0]
    assert payload["wire_compatibility"]["peer_version"] == peer_version
    assert payload["wire_compatibility_age_seconds"] == 0.0
    if warning_fragment is None:
        assert peer.warnings == ()
        assert report.healthy is True
    else:
        assert any(warning_fragment in warning for warning in peer.warnings)
        assert report.healthy is False


async def test_unreachable_doctor_probe_retains_status_wire_observation(tmp_path: Path) -> None:
    """Retain the last negotiated wire observation during a later connection failure."""
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    observation = WireCompatibility(
        local_version=2,
        peer_version=1,
        effective_version=1,
        warning="peer wire protocol version 1 is older than local version 2",
        observed_at=NOW - 75.0,
    )
    write_status(
        state,
        SyncStatus(
            local_id="fleet-a",
            written_at=NOW - 10.0,
            peers=[PeerSyncStatus(peer_id="hub-b", cursor=0, wire_compatibility=observation)],
        ),
    )

    report = await _diagnose(tmp_path, fetcher_factory=_unreachable_fetcher())

    peer = report.peers[0]
    assert peer.reachable is False
    assert peer.wire_compatibility == observation
    assert "peer unreachable" in peer.warnings
    assert any("wire compatibility" in warning for warning in peer.warnings)
    assert (
        json.loads(json.dumps(report.to_dict()))["peers"][0]["wire_compatibility_age_seconds"]
        == 75.0
    )


async def test_doctor_warns_past_the_clock_skew_threshold(tmp_path: Path) -> None:
    """Expose a measured skew that exceeds the configured acceptable magnitude."""
    fetch = _SkewProbeFetch(9.9)
    report = await diagnose(
        local_id="fleet-a",
        links=_links(),
        state_dir=tmp_path / "state",
        fetcher_factory=lambda _link: fetch,
    )
    peer = report.peers[0]
    assert peer.clock_skew_seconds == 9.9
    assert any("clock skew +9.9s exceeds" in w for w in peer.warnings)
    assert report.healthy is False
    assert json.loads(json.dumps(report.to_dict()))["peers"][0]["clock_skew_seconds"] == 9.9


async def test_doctor_records_a_small_skew_without_warning(tmp_path: Path) -> None:
    """Retain a small measured clock skew without declaring a skew failure."""
    fetch = _SkewProbeFetch(0.4)
    report = await diagnose(
        local_id="fleet-a",
        links=_links(),
        state_dir=tmp_path / "state",
        fetcher_factory=lambda _link: fetch,
    )
    peer = report.peers[0]
    assert peer.clock_skew_seconds == 0.4
    assert not any("clock skew" in w for w in peer.warnings)


async def test_doctor_honours_a_custom_skew_threshold(tmp_path: Path) -> None:
    """Apply the operator threshold to the measured peer clock skew."""
    fetch = _SkewProbeFetch(0.4)
    report = await diagnose(
        local_id="fleet-a",
        links=_links(),
        state_dir=tmp_path / "state",
        fetcher_factory=lambda _link: fetch,
        max_clock_skew_seconds=0.25,
    )
    assert any("exceeds ±0.2s" in w or "exceeds ±0.3s" in w for w in report.peers[0].warnings)


@pytest.mark.parametrize(
    "threshold", [float("nan"), float("inf"), float("-inf"), 10**400, -0.1, True]
)
async def test_doctor_rejects_invalid_skew_threshold_before_state(
    tmp_path: Path, threshold: float
) -> None:
    """Reject nonfinite, negative and Boolean skew limits before touching state."""
    state = tmp_path / "state"

    with pytest.raises(ValueError, match="maximum clock skew must be finite and nonnegative"):
        await diagnose(
            local_id="fleet-a",
            links=_links(),
            state_dir=state,
            fetcher_factory=lambda _link: pytest.fail("transport factory must not be called"),
            max_clock_skew_seconds=threshold,
        )

    assert not state.exists()


async def test_doctor_reads_an_unmeasured_skew_as_none(tmp_path: Path) -> None:
    """Keep absent welcome timing unmeasured rather than inventing a skew."""
    report = await diagnose(
        local_id="fleet-a",
        links=_links(),
        state_dir=tmp_path / "state",
        fetcher_factory=_reachable_fetcher(0),
    )
    assert report.peers[0].clock_skew_seconds is None
