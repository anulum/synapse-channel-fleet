# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — native public TLS and diagnostic clock qualification
"""Exercise real default TLS handshakes and diagnostic clock policy on both OS."""

from __future__ import annotations

import asyncio
import gc
import ssl
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

import pytest
from cryptography import x509
from synapse_channel.core.multihub_follower import EventFetcher
from synapse_channel.core.multihub_transport import network_fetcher
from websockets.asyncio.client import ClientConnection

from doctor_live_process_support import LOCAL_ID, PEER_ID, live_diagnostic
from hang_guard import HANG_GUARD_SECONDS
from multihub_serving_test_support import write_multihub_test_material
from synapse_fleet.doctor import default_tls_prober, diagnose, not_after_from_cert
from synapse_fleet.federation_trust import FederationTrust
from synapse_fleet.pinned_transport import pinned_connector_from_pem, pinned_tls_prober_from_pem
from synapse_fleet.sync_daemon import PeerLink


async def test_default_tls_probe_reads_actual_trusted_certificate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Read expiry through a real default-context handshake with an owned CA override."""
    material = write_multihub_test_material(tmp_path, hub_id="doctor-ca", senders=(LOCAL_ID,))
    certificate = x509.load_pem_x509_certificate(material.server_certificate.read_bytes())
    expected = certificate.not_valid_after_utc.timestamp()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(material.server_certificate, material.server_key)
    monkeypatch.setenv("SSL_CERT_FILE", str(material.server_certificate))
    writers: list[asyncio.StreamWriter] = []

    def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Retain only owned accepted transports until the real client closes them."""
        writers.append(writer)

    server = await asyncio.start_server(accept, "127.0.0.1", 0, ssl=context)
    port = server.sockets[0].getsockname()[1]
    try:
        expiry = await asyncio.wait_for(
            default_tls_prober("127.0.0.1", port), timeout=HANG_GUARD_SECONDS
        )
        assert expiry == expected
        incomplete: list[dict[str, object] | None] = [
            None,
            {},
            {"notAfter": None},
            {"notAfter": False},
        ]
        for mapping in incomplete:
            assert not_after_from_cert(mapping) is None
    finally:
        server.close()
        await server.wait_closed()
        for writer in writers:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=HANG_GUARD_SECONDS)


async def test_diagnostic_controls_refuse_invalid_values_before_state_creation(
    tmp_path: Path,
) -> None:
    """Reject invalid limits and clocks without initializing state or opening a connection."""

    def fetcher(link: PeerLink) -> EventFetcher:
        """Build the real lazy network transport if a peer is explicitly configured."""
        return network_fetcher(link.uri, local_id=LOCAL_ID)

    state = tmp_path / "invalid-diagnostic-controls"
    for value in (-1.0, float("nan"), float("inf"), True):
        for operation in (
            diagnose(
                local_id=LOCAL_ID,
                links=[],
                state_dir=state,
                fetcher_factory=fetcher,
                max_clock_skew_seconds=value,
            ),
            diagnose(
                local_id=LOCAL_ID,
                links=[],
                state_dir=state,
                fetcher_factory=fetcher,
                max_forward_backlog_age=value,
            ),
            diagnose(
                local_id=LOCAL_ID,
                links=[],
                state_dir=state,
                fetcher_factory=fetcher,
                max_status_age_seconds=value,
            ),
        ):
            with pytest.raises(ValueError, match="finite and nonnegative"):
                await operation
            assert not state.exists()
    for invalid in (float("nan"), float("inf"), 10**400, True):

        def invalid_clock(value: float = invalid) -> float:
            """Bind the actual malformed caller clock value for this request."""
            return value

        with pytest.raises(ValueError, match="doctor clock must be finite"):
            await diagnose(
                local_id=LOCAL_ID,
                links=[],
                state_dir=state,
                fetcher_factory=fetcher,
                clock=invalid_clock,
            )
        assert not state.exists()
    report = await diagnose(
        local_id=LOCAL_ID,
        links=[],
        state_dir=state,
        fetcher_factory=fetcher,
        max_clock_skew_seconds=0,
        max_forward_backlog_age=0,
        max_status_age_seconds=0,
    )
    assert report.healthy is False and report.peers == []
    assert "no peers configured for diagnosis" in report.status_warnings


async def test_live_diagnostics_measure_clock_and_certificate_horizon(tmp_path: Path) -> None:
    """Measure actual peer skew and expiry relative to the public caller clock contract."""
    async with live_diagnostic(tmp_path / "live-clock") as runtime:
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        material = runtime.material
        trust = FederationTrust.load(
            federation_store=material.fleet_federation_store,
            trust_config=material.fleet_trust_config,
            client_certificate_file=material.client_certificate,
            client_key_file=material.client_key,
        )
        snapshot = trust.snapshot_for(PEER_ID)
        assert len(snapshot.certificate_pins) == 1
        connector = pinned_connector_from_pem(
            snapshot.certificate_pem,
            source="owned diagnostic horizon",
            client_certificate_pem=snapshot.client_certificate_pem,
            client_key_pem=snapshot.client_key_pem,
        )

        @asynccontextmanager
        async def owned_connector(uri: str) -> AsyncIterator[ClientConnection]:
            """Retain the actual Fleet transport's owned close on each diagnosis."""
            async with connector(uri) as connection:
                assert isinstance(connection, ClientConnection)
                yield connection

        def fetcher(link: PeerLink) -> EventFetcher:
            """Measure a real handshake using the supported transport observation clock."""
            return network_fetcher(
                link.uri,
                local_id=LOCAL_ID,
                connector=owned_connector,
                authoriser=snapshot.authoriser(time.time),
                clock=lambda: time.time() + 120,
            )

        prober = pinned_tls_prober_from_pem(
            material.server_certificate.read_text(),
            source="owned diagnostic horizon",
            client_certificate_pem=material.client_certificate.read_bytes(),
            client_key_pem=material.client_key.read_bytes(),
        )
        certificate = x509.load_pem_x509_certificate(material.server_certificate.read_bytes())
        expiry = certificate.not_valid_after_utc.timestamp()
        parsed = urlparse(runtime.uri)
        assert parsed.hostname == "127.0.0.1" and parsed.port is not None
        assert await prober(parsed.hostname, parsed.port) == expiry
        for observed_at, warning in (
            (expiry - 3 * 86400, "tls certificate expires in 3.0 days"),
            (expiry + 86400, "tls certificate EXPIRED"),
        ):

            def observed_clock(value: float = observed_at) -> float:
                """Bind the supported diagnostic wall-clock sample independently of TLS."""
                return value

            report = await diagnose(
                local_id=LOCAL_ID,
                links=[PeerLink(peer_id=PEER_ID, uri=runtime.uri, batch_limit=100)],
                state_dir=runtime.state,
                fetcher_factory=fetcher,
                clock=observed_clock,
                tls_prober=prober,
            )
            finding = report.peers[0]
            assert finding.reachable is True and finding.tls_not_after == expiry
            assert finding.clock_skew_seconds is not None
            assert 115 < finding.clock_skew_seconds < 125
            assert any(w.startswith("clock skew ") for w in finding.warnings)
            assert warning in finding.warnings
    gc.collect()
