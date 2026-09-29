# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — live token fetcher tests
"""Prove just-in-time credential refresh and reflected-secret redaction."""

import pytest
from synapse_channel.core.clock_skew import ClockSkew
from synapse_channel.core.identity_keys import generate_signing_key
from synapse_channel.core.peer_identity import PeerRegistrationSigner
from synapse_channel.core.persistence import StoredEvent
from synapse_channel.core.protocol import ProtocolNegotiation

from synapse_fleet.live_token_fetcher import LiveTokenFetcher
from synapse_fleet.live_trust_fetcher import LiveTrustFetcher
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import BackoffPolicy, PeerLink, SyncDaemon
from synapse_fleet.token_source import RedactedPeerError, TokenFileSource, TokenSourceError


class FakeFetch:
    """Return no events while exposing production-shaped observations."""

    def __init__(self, token, calls):
        self.token = token
        self.calls = calls
        self.last_clock_skew = ClockSkew(peer_timestamp=9.0, observed_at=10.0, seconds=1.0)
        self.last_protocol_negotiation = ProtocolNegotiation(
            local_version=1,
            peer_version=1,
            effective_version=1,
            warning=None,
        )
        self.last_log_end_seq = 7

    async def __call__(self, after_seq):
        self.calls.append((self.token, after_seq))
        return []


def _source(tmp_path, value="token-one"):
    path = tmp_path / "peer.token"
    path.write_text(value, encoding="utf-8")
    path.chmod(0o600)
    return path, TokenFileSource(path, "hub-b")


async def test_fetcher_builds_eagerly_and_only_rebuilds_after_token_rotation(tmp_path):
    path, source = _source(tmp_path)
    built = []
    calls = []

    signer = PeerRegistrationSigner(generate_signing_key(), "fleet-a-key")

    def builder(uri, *, local_id, token, limit, signer):
        if token == "token-three":
            raise RuntimeError(f"builder reflected {token}")
        built.append((uri, local_id, token, limit, signer))
        return FakeFetch(token, calls)

    fetcher = LiveTokenFetcher(
        link=PeerLink(peer_id="hub-b", uri="ws://peer:8876", batch_limit=25),
        local_id="fleet-a",
        token_source=source,
        fetcher_builder=builder,
        signer=signer,
    )
    assert built == [("ws://peer:8876", "fleet-a", "token-one", 25, signer)]

    await fetcher(3)
    await fetcher(4)
    assert len(built) == 1

    path.write_text("token-two", encoding="utf-8")
    path.chmod(0o600)
    await fetcher(5)

    assert [entry[2] for entry in built] == ["token-one", "token-two"]
    assert calls == [("token-one", 3), ("token-one", 4), ("token-two", 5)]
    assert fetcher.last_clock_skew is not None
    assert fetcher.last_clock_skew.seconds == 1.0
    assert fetcher.last_protocol_negotiation is not None
    assert fetcher.last_protocol_negotiation.effective_version == 1
    assert fetcher.last_log_end_seq == 7

    path.write_text("token-three", encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(RedactedPeerError) as failure:
        await fetcher(6)
    assert "token-three" not in str(failure.value)
    assert failure.value.__context__ is None


async def test_open_peer_builds_with_none_token_and_invalid_observations_are_ignored():
    class BareFetch:
        last_clock_skew = "not-skew"
        last_protocol_negotiation = "not-negotiation"
        last_log_end_seq = True

        async def __call__(self, _after_seq):
            return []

    built = []

    def builder(_uri, *, token, **_kwargs):
        built.append(token)
        return BareFetch()

    fetcher = LiveTokenFetcher(
        link=PeerLink(peer_id="hub-b", uri="ws://peer:8876"),
        local_id="fleet-a",
        token_source=None,
        fetcher_builder=builder,
    )
    await fetcher(0)

    assert built == [None]
    assert fetcher.last_clock_skew is None
    assert fetcher.last_protocol_negotiation is None
    assert fetcher.last_log_end_seq is None


async def test_secret_scoped_exceptions_drop_causes_and_reflected_text(tmp_path):
    _path, source = _source(tmp_path, "TOP-SECRET")
    failure = ConnectionError("ordinary outage")
    reflected = [False]

    def builder(_uri, *, token, **_kwargs):
        async def fetch(_after_seq):
            if reflected[0]:
                raise RuntimeError(f"peer reflected {token}")
            raise failure

        return fetch

    fetcher = LiveTokenFetcher(
        link=PeerLink(peer_id="hub-b", uri="ws://peer:8876"),
        local_id="fleet-a",
        token_source=source,
        fetcher_builder=builder,
    )
    with pytest.raises(RedactedPeerError) as safe_failure:
        await fetcher(0)
    assert "ordinary outage" in str(safe_failure.value)
    assert safe_failure.value.__cause__ is None

    reflected[0] = True
    with pytest.raises(RedactedPeerError) as redacted:
        await fetcher(0)
    assert "TOP-SECRET" not in str(redacted.value)
    assert "<redacted>" in str(redacted.value)
    assert redacted.value.__cause__ is None
    assert redacted.value.__context__ is None


def test_missing_token_file_fails_before_transport_build(tmp_path):
    called = False

    def builder(*_args, **_kwargs):
        nonlocal called
        called = True

    with pytest.raises(TokenSourceError, match="unavailable"):
        LiveTokenFetcher(
            link=PeerLink(peer_id="hub-b", uri="ws://peer:8876"),
            local_id="fleet-a",
            token_source=TokenFileSource(tmp_path / "missing", "hub-b"),
            fetcher_builder=builder,
        )
    assert called is False


def test_eager_transport_builder_cannot_leak_the_initial_token(tmp_path):
    _path, source = _source(tmp_path, "INITIAL-BUILDER-SECRET")

    def builder(_uri, *, token, **_kwargs):
        raise RuntimeError(f"builder reflected {token}")

    with pytest.raises(RedactedPeerError) as failure:
        LiveTokenFetcher(
            link=PeerLink(peer_id="hub-b", uri="ws://peer:8876"),
            local_id="fleet-a",
            token_source=source,
            fetcher_builder=builder,
        )
    assert "INITIAL-BUILDER-SECRET" not in str(failure.value)
    assert failure.value.__context__ is None


def test_open_peer_builder_failure_preserves_the_original_exception():
    failure = RuntimeError("builder failed")

    def builder(*_args, **_kwargs):
        raise failure

    with pytest.raises(RuntimeError) as raised:
        LiveTokenFetcher(
            link=PeerLink(peer_id="hub-b", uri="ws://peer:8876"),
            local_id="fleet-a",
            token_source=None,
            fetcher_builder=builder,
        )
    assert raised.value is failure


async def test_live_trust_fetcher_refreshes_token_and_redacts_reflection(tmp_path, monkeypatch):
    from synapse_fleet import live_trust_fetcher as module

    path, source = _source(tmp_path, "trust-token-one")
    built = []
    reflect = [False]

    class Peer:
        certfiles = ("peer.pem",)

    class Snapshot:
        generation = "trust-generation"
        certificate_pem = b"certificate"
        client_certificate_pem = None
        client_key_pem = None
        peer = Peer()

        def authoriser(self, _clock):
            return None

    class Trust:
        def snapshot_for(self, peer_id):
            assert peer_id == "hub-b"
            return Snapshot()

    def builder(_uri, *, token, **_kwargs):
        if token == "trust-token-three":
            raise RuntimeError(f"builder reflected {token}")
        built.append(token)

        async def fetch(_after_seq):
            if reflect[0]:
                raise RuntimeError(f"peer reflected {token}")
            return []

        return fetch

    monkeypatch.setattr(module, "pinned_connector_from_pem", lambda *_args, **_kwargs: object())
    monkeypatch.setattr(module, "network_fetcher", builder)
    fetcher = LiveTrustFetcher(
        link=PeerLink(peer_id="hub-b", uri="wss://peer:8876"),
        local_id="fleet-a",
        token_source=source,
        trust=Trust(),
    )

    await fetcher(0)
    path.write_text("trust-token-two", encoding="utf-8")
    path.chmod(0o600)
    await fetcher(0)
    assert built == ["trust-token-one", "trust-token-two"]

    reflect[0] = True
    with pytest.raises(RedactedPeerError) as failure:
        await fetcher(0)
    assert "trust-token-two" not in str(failure.value)
    assert failure.value.__cause__ is None
    assert failure.value.__context__ is None

    reflect[0] = False
    path.write_text("trust-token-three", encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(RedactedPeerError) as builder_failure:
        await fetcher(0)
    assert "trust-token-three" not in str(builder_failure.value)
    assert builder_failure.value.__context__ is None


async def test_live_trust_fetcher_rebuilds_before_using_rotated_client_identity(monkeypatch):
    from synapse_fleet import live_trust_fetcher as module

    class Peer:
        certfiles = ("peer.pem",)

    class Snapshot:
        certificate_pem = "server pin"
        peer = Peer()

        def __init__(self, generation, certificate, private_key):
            self.generation = generation
            self.client_certificate_pem = certificate
            self.client_key_pem = private_key

        def authoriser(self, _clock):
            return None

    snapshots = [
        Snapshot("generation-one", b"client-one", b"key-one"),
        Snapshot("generation-two", b"client-two", b"key-two"),
    ]
    selected = [0]

    class Trust:
        def snapshot_for(self, peer_id):
            assert peer_id == "hub-b"
            return snapshots[selected[0]]

    connector_builds = []

    def connector(certificate_pem, **kwargs):
        connector_builds.append((certificate_pem, kwargs))
        return object()

    def builder(_uri, **_kwargs):
        async def fetch(_after_seq):
            return []

        return fetch

    monkeypatch.setattr(module, "pinned_connector_from_pem", connector)
    monkeypatch.setattr(module, "network_fetcher", builder)
    fetcher = LiveTrustFetcher(
        link=PeerLink(peer_id="hub-b", uri="wss://peer:8876"),
        local_id="fleet-a",
        token_source=None,
        trust=Trust(),
    )

    await fetcher(0)
    selected[0] = 1
    await fetcher(1)

    assert [build[1]["client_certificate_pem"] for build in connector_builds] == [
        b"client-one",
        b"client-two",
    ]
    assert [build[1]["client_key_pem"] for build in connector_builds] == [
        b"key-one",
        b"key-two",
    ]
    assert fetcher.generation == "generation-two"


async def test_one_running_daemon_rotates_then_recovers_from_unreadable_token(tmp_path):
    path, source = _source(tmp_path, "daemon-token-one")
    clock = [10_000.0]
    built = []
    reflect = [False]

    def builder(_uri, *, token, **_kwargs):
        built.append(token)

        async def fetch(after_seq):
            if reflect[0]:
                raise RuntimeError(f"peer reflected {token}")
            if token == "daemon-token-two" and after_seq == 0:
                return [
                    StoredEvent(
                        seq=1,
                        ts=1_000.0,
                        kind="task_update",
                        payload={"task_id": "rotated"},
                    )
                ]
            return []

        return fetch

    link = PeerLink(
        peer_id="hub-b",
        uri="ws://peer:8876",
        token_source=source,
        poll_interval=1.0,
    )
    daemon = SyncDaemon(
        local_id="fleet-a",
        links=[link],
        journal=PeerJournal(tmp_path / "state"),
        fetcher_factory=lambda configured_link: LiveTokenFetcher(
            link=configured_link,
            local_id="fleet-a",
            token_source=configured_link.token_source,
            fetcher_builder=builder,
        ),
        backoff=BackoffPolicy(initial=1.0, maximum=1.0),
        clock=lambda: clock[0],
        elapsed_clock=lambda: clock[0],
    )

    first = await daemon.run_cycle()
    assert first.peers[0].consecutive_failures == 0

    path.write_text("daemon-token-two", encoding="utf-8")
    path.chmod(0o600)
    clock[0] += 2.0
    rotated = await daemon.run_cycle()
    assert rotated.peers[0].cursor == 1
    assert built == ["daemon-token-one", "daemon-token-two"]

    path.chmod(0o000)
    clock[0] += 2.0
    unreadable = await daemon.run_cycle()
    assert unreadable.peers[0].consecutive_failures == 1
    assert "daemon-token-one" not in str(unreadable.peers[0].last_error)
    assert "daemon-token-two" not in str(unreadable.peers[0].last_error)

    path.chmod(0o400)
    clock[0] += 2.0
    recovered = await daemon.run_cycle()
    assert recovered.peers[0].consecutive_failures == 0
    assert recovered.peers[0].cursor == 1

    reflect[0] = True
    clock[0] += 2.0
    reflected = await daemon.run_cycle()
    assert reflected.peers[0].consecutive_failures == 1
    assert "daemon-token-two" not in str(reflected.peers[0].last_error)
    assert "<redacted>" in str(reflected.peers[0].last_error)
