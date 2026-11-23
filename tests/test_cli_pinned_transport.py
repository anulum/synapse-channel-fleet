# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the operator CLI
"""Pinned endpoint routing and alias diagnosis regressions."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from synapse_channel.core.multihub_follower import EventFetcher
from synapse_channel.core.persistence import StoredEvent

from cli_legacy_support import (
    TransportState,
    _pinned_setup,
)
from cli_legacy_support import (
    fake_transport as fake_transport,
)
from synapse_fleet import cli, peer_transport_selection
from synapse_fleet.doctor import TlsProber
from synapse_fleet.sync_status import SyncStatus, write_status


async def test_sync_factory_uses_pinned_connector_for_pinned_peer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Select pinned TLS and reject plaintext for a pinned peer."""
    from synapse_fleet import live_trust_fetcher
    from synapse_fleet.federation_trust import FederationTrust
    from synapse_fleet.pinned_transport import PinnedTransportError
    from synapse_fleet.sync_daemon import PeerLink

    _certfile, store, trust_path = _pinned_setup(tmp_path)
    trust = FederationTrust.load(federation_store=store, trust_config=trust_path)
    captured = {}

    def fake_network_fetcher(
        uri: str,
        *,
        local_id: str,
        token: str | None = None,
        limit: int | None = None,
        **kwargs: object,
    ) -> EventFetcher:
        """Record connector arguments and return the test event stream."""
        captured.update(kwargs)

        async def fetch(after_seq: int) -> list[StoredEvent]:
            """Supply the scenario response for the requested journal cursor."""
            return []

        return fetch

    monkeypatch.setattr(live_trust_fetcher, "network_fetcher", fake_network_fetcher)
    factory = peer_transport_selection.default_fetcher_factory("fleet-a", trust=trust)
    fetcher = factory(PeerLink(peer_id="hub-b", uri="wss://127.0.0.1:8890"))
    await fetcher(0)
    connector = captured["connector"]
    assert callable(connector)
    # The pinned connector is fail-closed: a plaintext URI for a pinned
    # peer must be refused, never silently unprotected.
    with pytest.raises(PinnedTransportError, match="wss://"):
        connector("ws://127.0.0.1:8890")


async def test_sync_factory_denies_epoch_expired_peer_before_transport(tmp_path: Path) -> None:
    """Refuse an expired federation record before attempting its endpoint."""
    import time

    from synapse_channel.core.multihub_transport import MultiHubFetchError

    from synapse_fleet.federation_trust import FederationTrust
    from synapse_fleet.sync_daemon import PeerLink

    _certfile, store, trust_path = _pinned_setup(tmp_path, expires_at=time.time() - 60.0)
    trust = FederationTrust.load(federation_store=store, trust_config=trust_path)
    fetch = peer_transport_selection.default_fetcher_factory("fleet-a", trust=trust)(
        PeerLink(peer_id="hub-b", uri="wss://127.0.0.1:1")
    )

    with pytest.raises(MultiHubFetchError, match="expired_peering"):
        await fetch(0)


def test_sync_factory_keeps_default_connector_without_trust(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Retain the default transport when no trust record is configured."""
    from synapse_fleet.sync_daemon import PeerLink

    captured = {}

    def fake_network_fetcher(
        uri: str,
        *,
        local_id: str,
        token: str | None = None,
        limit: int | None = None,
        **kwargs: object,
    ) -> EventFetcher:
        """Record connector arguments and return the test event stream."""
        captured.update(kwargs)

        async def fetch(after_seq: int) -> list[StoredEvent]:
            """Supply the scenario response for the requested journal cursor."""
            return []

        return fetch

    monkeypatch.setattr(peer_transport_selection, "network_fetcher", fake_network_fetcher)
    factory = peer_transport_selection.default_fetcher_factory("fleet-a")
    factory(PeerLink(peer_id="hub-b", uri="ws://peer:8876"))
    assert "connector" not in captured


def test_dispatching_prober_is_none_without_trust() -> None:
    """Avoid installing a TLS dispatcher without trusted links."""
    assert peer_transport_selection.trust_dispatching_prober([], {}) is None


async def test_dispatching_prober_routes_pinned_and_default_hosts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Route configured pins independently from unmatched TLS endpoints."""
    from synapse_fleet.federation_trust import FederationTrust
    from synapse_fleet.sync_daemon import PeerLink

    _certfile, store, trust_path = _pinned_setup(tmp_path)
    trust = FederationTrust.load(federation_store=store, trust_config=trust_path)
    calls = []

    def fake_pinned_prober(
        certificate_pem: str,
        *,
        source: str,
        client_certificate_pem: str | None,
        client_key_pem: str | None,
    ) -> TlsProber:
        """Record pinned TLS routing and expose the scenario expiry probe."""
        assert client_certificate_pem is None
        assert client_key_pem is None

        async def probe(host: str, port: int) -> float | None:
            """Report the scenario TLS expiry while recording its selected endpoint."""
            calls.append(("pinned", host, port))
            return 123.0

        return probe

    async def fake_default(host: str, port: int) -> float | None:
        """Provide the default TLS expiry for an unpinned endpoint."""
        calls.append(("default", host, port))
        return 456.0

    monkeypatch.setattr(peer_transport_selection, "pinned_tls_prober_from_pem", fake_pinned_prober)
    monkeypatch.setattr(peer_transport_selection, "default_tls_prober", fake_default)
    links = [
        PeerLink(peer_id="hub-b", uri="wss://127.0.0.1:8890"),
        PeerLink(peer_id="hub-open", uri="wss://open:8891"),
    ]
    probe = peer_transport_selection.trust_dispatching_prober(links, {"hub-b": trust})
    assert probe is not None
    assert await probe("127.0.0.1", 8890) == 123.0
    assert probe is not None
    assert await probe("other", 9999) == 456.0
    assert calls == [("pinned", "127.0.0.1", 8890), ("default", "other", 9999)]


def test_dispatching_prober_denies_an_unconfigured_link(tmp_path: Path) -> None:
    """Refuse a trusted link absent from the loaded trust configuration."""
    from synapse_fleet.federation_trust import FederationTrust, FleetTrustError
    from synapse_fleet.sync_daemon import PeerLink

    _certfile, store, trust_path = _pinned_setup(tmp_path)
    trust = FederationTrust.load(federation_store=store, trust_config=trust_path)

    with pytest.raises(FleetTrustError, match="not in the trust config"):
        peer_transport_selection.trust_dispatching_prober(
            [PeerLink(peer_id="hub-x", uri="wss://other:9999")],
            {"hub-x": trust},
        )


async def test_dispatching_prober_skips_a_link_without_hostname(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Use the default probe when a link has no routable hostname."""
    from synapse_fleet.federation_trust import FederationTrust
    from synapse_fleet.sync_daemon import PeerLink

    _certfile, store, trust_path = _pinned_setup(tmp_path)
    trust = FederationTrust.load(federation_store=store, trust_config=trust_path)

    async def fake_default(host: str, port: int) -> float | None:
        """Provide the default TLS expiry for an unpinned endpoint."""
        return 456.0

    monkeypatch.setattr(peer_transport_selection, "default_tls_prober", fake_default)
    probe = peer_transport_selection.trust_dispatching_prober(
        [PeerLink(peer_id="hub-b", uri="wss://")], {"hub-b": trust}
    )
    assert probe is not None
    assert await probe("127.0.0.1", 8890) == 456.0


def test_doctor_with_trust_probes_the_pinned_peer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_transport: TransportState
) -> None:
    """Send the configured TLS endpoint through its pinned prober."""
    _certfile, store, trust_path = _pinned_setup(tmp_path)
    probed = []

    def fake_pinned_prober(certificate_pem: str, *, source: str, **identity: object) -> TlsProber:
        """Record pinned TLS routing and expose the scenario expiry probe."""
        assert identity == {"client_certificate_pem": None, "client_key_pem": None}

        async def probe(host: str, port: int) -> float | None:
            """Report the scenario TLS expiry while recording its selected endpoint."""
            probed.append((host, port))
            return 1e12  # far future: no expiry warning

        return probe

    monkeypatch.setattr(peer_transport_selection, "pinned_tls_prober_from_pem", fake_pinned_prober)
    state = tmp_path / "state"
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=wss://127.0.0.1:8890",
            "--federation-store",
            str(store),
            "--trust-config",
            str(trust_path),
        ]
    )
    assert probed == [("127.0.0.1", 8890)]
    assert code in (0, 1)


def test_doctor_maps_fleet_alias_to_federation_domain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fake_transport: TransportState,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Diagnose an operator alias using its actual federation domain."""
    write_status(tmp_path / "state", SyncStatus("fleet-a", time.time(), []))
    from synapse_fleet import live_trust_fetcher

    fake_transport["events"] = []
    _certfile, store, trust_path = _pinned_setup(
        tmp_path, peer_id="operator-alias", domain_id="hub-b"
    )

    def fake_pinned_prober(_certificate_pem: str, **_kwargs: object) -> TlsProber:
        """Record pinned TLS routing and expose the scenario expiry probe."""

        async def probe(_host: str, _port: int) -> float | None:
            """Report the scenario TLS expiry while recording its selected endpoint."""
            return 1e12

        return probe

    def fake_pinned_fetcher(_uri: str, **_kwargs: object) -> EventFetcher:
        """Return the empty pinned peer response used by alias diagnosis."""

        async def fetch(_after_seq: int) -> list[StoredEvent]:
            """Supply the scenario response for the requested journal cursor."""
            return []

        return fetch

    monkeypatch.setattr(peer_transport_selection, "pinned_tls_prober_from_pem", fake_pinned_prober)
    monkeypatch.setattr(live_trust_fetcher, "network_fetcher", fake_pinned_fetcher)
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "operator-alias=wss://127.0.0.1:8890",
            "--federation-store",
            str(store),
            "--trust-config",
            str(trust_path),
            "--json",
        ]
    )
    report = json.loads(capsys.readouterr().out)
    assert code == 0
    assert report["peers"][0]["peering_state"] == "active"
