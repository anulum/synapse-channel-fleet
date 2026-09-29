# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the doctor health checks
"""Diagnosis over injected probes, real journal/store files."""

import asyncio
import json
import ssl
import subprocess  # nosec B404

import pytest
from synapse_channel.core.federation import FederationPeer
from synapse_channel.core.federation_store import (
    FederationRecord,
    PeerProvenance,
    save_store,
)
from synapse_channel.core.persistence import StoredEvent
from synapse_channel.core.protocol import WIRE_PROTOCOL_VERSION, negotiate_protocol_version

from synapse_fleet import doctor
from synapse_fleet.doctor import (
    CERT_EXPIRY_WARN_DAYS,
    default_tls_prober,
    diagnose,
    not_after_from_cert,
)
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal
from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus, write_status
from synapse_fleet.wire_compatibility import WireCompatibility

NOW = 1_000_000.0


def _event(seq):
    return StoredEvent(seq=seq, ts=1000.0 + seq, kind="task_update", payload={"n": seq})


def _reachable_fetcher(pending):
    async def fetch(after_seq):
        return [_event(after_seq + i + 1) for i in range(pending)]

    return lambda _link: fetch


def _unreachable_fetcher():
    async def fetch(after_seq):
        raise ConnectionError("refused")

    return lambda _link: fetch


def _links(uri="ws://peer:8876"):
    return [PeerLink(peer_id="hub-b", uri=uri)]


async def _diagnose(tmp_path, **kwargs):
    kwargs.setdefault("local_id", "fleet-a")
    kwargs.setdefault("links", _links())
    kwargs.setdefault("state_dir", str(tmp_path / "state"))
    kwargs.setdefault("clock", lambda: NOW)
    kwargs.setdefault("monotonic", iter([0.0, 0.05]).__next__)
    return await diagnose(**kwargs)


async def test_healthy_peer_no_lag(tmp_path):
    report = await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(0))
    peer = report.peers[0]
    assert peer.reachable is True
    assert peer.rtt_ms == pytest.approx(50.0)
    assert peer.pending_events == 0
    assert peer.warnings == ()
    assert report.healthy is True


async def test_cursor_lag_is_warned(tmp_path):
    report = await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(4))
    assert "cursor lag 4 events" in report.peers[0].warnings
    assert report.healthy is False


async def test_large_lag_reports_at_least(tmp_path):
    report = await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(100))
    assert "cursor lag at least 100 events" in report.peers[0].warnings


async def test_unreachable_peer_is_flagged(tmp_path):
    report = await _diagnose(tmp_path, fetcher_factory=_unreachable_fetcher())
    peer = report.peers[0]
    assert peer.reachable is False
    assert "ConnectionError" in peer.error
    assert "peer unreachable" in peer.warnings


async def test_corrupt_mirror_is_flagged(tmp_path):
    journal = PeerJournal(tmp_path / "state")
    journal.append_events("hub-b", [_event(1)])
    (tmp_path / "state" / "journal" / "hub-b.jsonl").write_text("garbage\n")
    report = await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(0))
    assert report.peers[0].journal_ok is False
    assert any("mirror corrupt" in w for w in report.peers[0].warnings)


async def test_status_age_reported(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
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


async def test_no_status_snapshot_age_is_none(tmp_path):
    report = await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(0))
    assert report.status_age_s is None


async def test_status_snapshot_without_numeric_written_at_has_no_age(tmp_path, monkeypatch):
    monkeypatch.setattr(
        doctor,
        "read_status",
        lambda _state_dir: {"local_id": "fleet-a", "written_at": "unknown", "peers": []},
    )

    report = await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(0))

    assert report.status_age_s is None


async def test_malformed_status_written_at_is_refused(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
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
async def test_malformed_recorded_wire_status_is_refused(tmp_path, peers):
    state = tmp_path / "state"
    state.mkdir()
    status_path = state / "status.json"
    status_path.write_text(json.dumps({"local_id": "fleet-a", "written_at": NOW, "peers": peers}))
    status_path.chmod(0o600)

    with pytest.raises(JournalIntegrityError, match="peer array|must be an object"):
        await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(0))


async def test_tls_prober_returning_no_expiry_adds_no_warning(tmp_path):
    async def prober(host, port):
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


async def test_tls_expiry_within_window_is_warned(tmp_path):
    soon = NOW + 5 * 86400.0

    async def prober(host, port):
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


async def test_tls_expired_certificate_is_warned(tmp_path):
    async def prober(host, port):
        return NOW - 86400.0

    report = await _diagnose(
        tmp_path,
        links=_links("wss://peer.example:8876"),
        fetcher_factory=_reachable_fetcher(0),
        tls_prober=prober,
        monotonic=iter([0.0, 0.01]).__next__,
    )
    assert "tls certificate EXPIRED" in report.peers[0].warnings


async def test_tls_healthy_certificate_no_warning(tmp_path):
    async def prober(host, port):
        return NOW + (CERT_EXPIRY_WARN_DAYS + 100) * 86400.0

    report = await _diagnose(
        tmp_path,
        links=_links("wss://peer.example:8876"),
        fetcher_factory=_reachable_fetcher(0),
        tls_prober=prober,
        monotonic=iter([0.0, 0.01]).__next__,
    )
    assert report.peers[0].warnings == ()


async def test_tls_probe_failure_is_tolerated(tmp_path):
    async def prober(host, port):
        raise TimeoutError("no route")

    report = await _diagnose(
        tmp_path,
        links=_links("wss://peer.example:8876"),
        fetcher_factory=_reachable_fetcher(0),
        tls_prober=prober,
        monotonic=iter([0.0, 0.01]).__next__,
    )
    assert any("tls probe failed" in w for w in report.peers[0].warnings)


async def test_default_tls_probe_failure_is_labelled_system_ca(tmp_path, monkeypatch):
    async def prober(host, port):
        raise TimeoutError("no route")

    monkeypatch.setattr(doctor, "default_tls_prober", prober)
    report = await _diagnose(
        tmp_path,
        links=_links("wss://peer.example:8876"),
        fetcher_factory=_reachable_fetcher(0),
        monotonic=iter([0.0, 0.01]).__next__,
    )
    assert any("system-CA tls probe failed" in w for w in report.peers[0].warnings)


async def test_default_tls_probe_expiry_is_labelled_system_ca(tmp_path, monkeypatch):
    soon = NOW + 5 * 86400.0

    async def prober(host, port):
        return soon

    monkeypatch.setattr(doctor, "default_tls_prober", prober)
    report = await _diagnose(
        tmp_path,
        links=_links("wss://peer.example:8876"),
        fetcher_factory=_reachable_fetcher(0),
        monotonic=iter([0.0, 0.01]).__next__,
    )
    assert any("system-CA tls certificate expires in" in w for w in report.peers[0].warnings)


async def test_default_tls_probe_expired_certificate_is_labelled_system_ca(tmp_path, monkeypatch):
    async def prober(host, port):
        return NOW - 86400.0

    monkeypatch.setattr(doctor, "default_tls_prober", prober)
    report = await _diagnose(
        tmp_path,
        links=_links("wss://peer.example:8876"),
        fetcher_factory=_reachable_fetcher(0),
        monotonic=iter([0.0, 0.01]).__next__,
    )
    assert "system-CA tls certificate EXPIRED" in report.peers[0].warnings


def _store(tmp_path, *, revoked=False, expires_at=None):
    peer = FederationPeer(domain_id="hub-b", revoked=revoked, expires_at=expires_at)
    record = FederationRecord(
        peer=peer,
        provenance=PeerProvenance(source="test", imported_at=NOW, confirmed_by="op"),
    )
    path = tmp_path / "federation.json"
    save_store(path, [record])
    return str(path)


async def test_active_peering_is_healthy(tmp_path):
    store = _store(tmp_path, expires_at=NOW + 86400.0)
    report = await _diagnose(
        tmp_path, fetcher_factory=_reachable_fetcher(0), federation_store=store
    )
    assert report.peers[0].peering_state == "active"
    assert report.healthy is True


async def test_revoked_peering_is_warned(tmp_path):
    store = _store(tmp_path, revoked=True)
    report = await _diagnose(
        tmp_path, fetcher_factory=_reachable_fetcher(0), federation_store=store
    )
    assert report.peers[0].peering_state == "revoked"
    assert "peering revoked" in report.peers[0].warnings


async def test_expired_peering_is_warned(tmp_path):
    store = _store(tmp_path, expires_at=NOW - 1.0)
    report = await _diagnose(
        tmp_path, fetcher_factory=_reachable_fetcher(0), federation_store=store
    )
    assert report.peers[0].peering_state == "expired"


async def test_unknown_peer_in_store_is_warned(tmp_path):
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
    tmp_path, revoked, expires_at, expected
):
    store = _store(tmp_path, revoked=revoked, expires_at=expires_at)
    report = await _diagnose(
        tmp_path,
        links=[PeerLink(peer_id="operator-alias", uri="ws://peer:8876")],
        fetcher_factory=_reachable_fetcher(0),
        federation_store=store,
        peer_domain_ids={"operator-alias": "hub-b"},
    )
    assert report.peers[0].peering_state == expected


async def test_explicit_domain_mapping_does_not_fallback_for_missing_alias(tmp_path):
    store = _store(tmp_path, expires_at=NOW + 86400.0)
    report = await _diagnose(
        tmp_path,
        fetcher_factory=_reachable_fetcher(0),
        federation_store=store,
        peer_domain_ids={},
    )
    assert report.peers[0].peering_state == "unknown-peer"


def test_not_after_from_cert_parses_and_tolerates_missing():
    assert not_after_from_cert({"notAfter": "Oct  1 14:26:21 2026 GMT"}) == pytest.approx(
        1790864781.0
    )
    assert not_after_from_cert(None) is None
    assert not_after_from_cert({}) is None
    assert not_after_from_cert({"subject": ()}) is None


@pytest.mark.integration
async def test_default_tls_prober_reads_live_certificate():
    import socket

    try:
        expiry = await default_tls_prober("portal.remanentia.com", 443)
    except (OSError, socket.gaierror):
        pytest.skip("no network to the live portal endpoint")
    assert expiry is not None and expiry > 0


async def test_default_tls_prober_reads_a_local_trusted_certificate(tmp_path, monkeypatch):
    """Exercise the default prober through a real loopback TLS handshake."""
    certificate = tmp_path / "doctor.pem"
    key = tmp_path / "doctor.key"
    subprocess.run(  # nosec B603 B607 -- fixed test-only command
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
    monkeypatch.setattr(doctor.ssl, "create_default_context", lambda: client_context)

    async def close_connection(_reader, writer):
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


async def test_report_serialises_to_dict(tmp_path):
    report = await _diagnose(tmp_path, fetcher_factory=_reachable_fetcher(0))
    payload = report.to_dict()
    assert payload["local_id"] == "fleet-a"
    assert payload["healthy"] is True
    assert payload["peers"][0]["peer_id"] == "hub-b"


class _SkewProbeFetch:
    """Probe fetcher object mirroring the core transport's skew attribute."""

    def __init__(self, seconds):
        from synapse_channel.core.clock_skew import ClockSkew

        self.last_clock_skew = ClockSkew(
            peer_timestamp=1000.0 - seconds, observed_at=1000.0, seconds=seconds
        )

    async def __call__(self, after_seq):
        return []


class _NegotiatedProbeFetch:
    """Probe carrying Core's negotiate-down result through the doctor path."""

    def __init__(self, peer_version):
        self.last_protocol_negotiation = negotiate_protocol_version(peer_version)

    async def __call__(self, _after_seq):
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
    tmp_path, peer_version, effective_version, warning_fragment
):
    fetch = _NegotiatedProbeFetch(peer_version)
    report = await _diagnose(tmp_path, fetcher_factory=lambda _link: fetch)

    peer = report.peers[0]
    assert peer.reachable is True
    assert peer.error is None
    assert peer.wire_compatibility is not None
    assert peer.wire_compatibility.local_version == WIRE_PROTOCOL_VERSION
    assert peer.wire_compatibility.peer_version == peer_version
    assert peer.wire_compatibility.effective_version == effective_version
    payload = report.to_dict()["peers"][0]
    assert payload["wire_compatibility"]["peer_version"] == peer_version
    assert payload["wire_compatibility_age_seconds"] == 0.0
    if warning_fragment is None:
        assert peer.warnings == ()
        assert report.healthy is True
    else:
        assert any(warning_fragment in warning for warning in peer.warnings)
        assert report.healthy is False


async def test_unreachable_doctor_probe_retains_status_wire_observation(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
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
    assert report.to_dict()["peers"][0]["wire_compatibility_age_seconds"] == 75.0


async def test_doctor_warns_past_the_clock_skew_threshold(tmp_path):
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
    assert report.to_dict()["peers"][0]["clock_skew_seconds"] == 9.9


async def test_doctor_records_a_small_skew_without_warning(tmp_path):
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


async def test_doctor_honours_a_custom_skew_threshold(tmp_path):
    fetch = _SkewProbeFetch(0.4)
    report = await diagnose(
        local_id="fleet-a",
        links=_links(),
        state_dir=tmp_path / "state",
        fetcher_factory=lambda _link: fetch,
        max_clock_skew_seconds=0.25,
    )
    assert any("exceeds ±0.2s" in w or "exceeds ±0.3s" in w for w in report.peers[0].warnings)


@pytest.mark.parametrize("threshold", [float("nan"), float("inf"), float("-inf"), -0.1, True])
async def test_doctor_rejects_invalid_skew_threshold_before_state(tmp_path, threshold):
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


async def test_doctor_reads_an_unmeasured_skew_as_none(tmp_path):
    report = await diagnose(
        local_id="fleet-a",
        links=_links(),
        state_dir=tmp_path / "state",
        fetcher_factory=_reachable_fetcher(0),
    )
    assert report.peers[0].clock_skew_seconds is None
