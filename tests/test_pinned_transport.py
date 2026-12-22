# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for pinned client-side TLS
"""Pin-anchored contexts, fail-closed connector, live pinned prober."""

import asyncio
import datetime
import ipaddress
import ssl
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from synapse_channel.core.multihub_transport import PING_INTERVAL

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet import pinned_transport
from synapse_fleet.pinned_transport import (
    PinnedTransportError,
    pinned_connector,
    pinned_connector_from_pem,
    pinned_ssl_context,
    pinned_ssl_context_from_pem,
    pinned_tls_prober,
    pinned_tls_prober_from_pem,
)


def _make_cert(tmp_path: Path, name: str) -> tuple[Path, Path]:
    """Generate one self-signed EC cert with loopback SANs."""
    cert = tmp_path / f"{name}.pem"
    key = tmp_path / f"{name}.key"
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
            str(cert),
            "-days",
            "2",
            "-nodes",
            "-subj",
            f"/CN={name}",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


@pytest.fixture()
def pinned_cert(tmp_path: Path) -> tuple[Path, Path]:
    return _make_cert(tmp_path, "soak-hub")


@pytest.fixture()
def other_cert(tmp_path: Path) -> tuple[Path, Path]:
    return _make_cert(tmp_path, "impostor")


async def _pinned_tls_server(certfile: Path, keyfile: Path) -> tuple[asyncio.Server, int]:
    """Start a TLS server presenting the given certificate."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(certfile), str(keyfile))

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=context)
    port = server.sockets[0].getsockname()[1]
    return server, port


async def _mutual_tls_server(
    certfile: Path, keyfile: Path, client_ca: Path
) -> tuple[asyncio.Server, int, asyncio.Event]:
    """Start a TLS server that refuses clients without the pinned identity."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(certfile), str(keyfile))
    context.load_verify_locations(cafile=str(client_ca))
    context.verify_mode = ssl.CERT_REQUIRED
    observed = asyncio.Event()

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if writer.get_extra_info("peercert"):
            observed.set()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=context)
    port = server.sockets[0].getsockname()[1]
    return server, port, observed


def test_pinned_context_is_verifying(pinned_cert: tuple[Path, Path]) -> None:
    cert, _key = pinned_cert
    context = pinned_ssl_context(cert)
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert context.cert_store_stats()["x509_ca"] == 1


def test_snapshot_context_accepts_every_certificate_in_a_rotation_overlap(
    pinned_cert: tuple[Path, Path], other_cert: tuple[Path, Path]
) -> None:
    first, _first_key = pinned_cert
    second, _second_key = other_cert
    certificate_pem = first.read_text() + second.read_text()
    context = pinned_ssl_context_from_pem(certificate_pem, source="rotation overlap")
    connector = pinned_connector_from_pem(certificate_pem, source="rotation overlap")

    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert context.cert_store_stats()["x509_ca"] == 2
    with pytest.raises(PinnedTransportError, match="wss://"):
        connector("ws://peer:8876")


async def test_snapshot_context_presents_captured_client_identity(
    pinned_cert: tuple[Path, Path], other_cert: tuple[Path, Path]
) -> None:
    server_cert, server_key = pinned_cert
    client_cert, client_key = other_cert
    server, port, observed = await _mutual_tls_server(server_cert, server_key, client_cert)
    context = pinned_ssl_context_from_pem(
        server_cert.read_text(),
        source="server pin",
        client_certificate_pem=client_cert.read_bytes(),
        client_key_pem=client_key.read_bytes(),
    )
    client_cert.unlink()
    client_key.unlink()
    try:
        _reader, writer = await asyncio.open_connection(
            "127.0.0.1",
            port,
            ssl=context,
            server_hostname="127.0.0.1",
        )
        writer.close()
        await writer.wait_closed()
        await asyncio.wait_for(observed.wait(), timeout=HANG_GUARD_SECONDS)
    finally:
        server.close()
        await server.wait_closed()


def test_snapshot_context_refuses_partial_or_mismatched_client_identity(
    pinned_cert: tuple[Path, Path], other_cert: tuple[Path, Path]
) -> None:
    server_cert, _server_key = pinned_cert
    client_cert, _client_key = other_cert
    with pytest.raises(PinnedTransportError, match="provided together"):
        pinned_ssl_context_from_pem(
            server_cert.read_text(),
            source="server pin",
            client_certificate_pem=client_cert.read_bytes(),
        )
    with pytest.raises(PinnedTransportError, match="client identity unusable"):
        pinned_ssl_context_from_pem(
            server_cert.read_text(),
            source="server pin",
            client_certificate_pem=client_cert.read_bytes(),
            client_key_pem=pinned_cert[1].read_bytes(),
        )


def test_missing_certfile_raises(tmp_path: Path) -> None:
    with pytest.raises(PinnedTransportError, match="unusable"):
        pinned_ssl_context(tmp_path / "absent.pem")


def test_garbage_certfile_raises(tmp_path: Path) -> None:
    path = tmp_path / "junk.pem"
    path.write_text("not a certificate")
    with pytest.raises(PinnedTransportError, match="unusable"):
        pinned_ssl_context(path)


def test_connector_refuses_plaintext_uri(pinned_cert: tuple[Path, Path]) -> None:
    cert, _key = pinned_cert
    connect = pinned_connector(cert)
    with pytest.raises(PinnedTransportError, match="wss://"):
        connect("ws://peer:8876")


def test_connector_passes_the_pinned_context(
    pinned_cert: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    cert, _key = pinned_cert
    captured: dict[str, object] = {}

    def fake_connect(uri: str, **kwargs: object) -> object:
        captured["uri"] = uri
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(pinned_transport, "connect", fake_connect)
    connect = pinned_connector(cert)
    connect("wss://peer:8890")
    assert captured["uri"] == "wss://peer:8890"
    assert isinstance(captured["ssl"], ssl.SSLContext)
    assert captured["ssl"].verify_mode is ssl.CERT_REQUIRED
    assert captured["ping_interval"] == PING_INTERVAL


async def test_pinned_prober_reads_expiry_from_a_live_pinned_server(
    pinned_cert: tuple[Path, Path],
) -> None:
    cert, key = pinned_cert
    server, port = await _pinned_tls_server(cert, key)
    try:
        probe = pinned_tls_prober(cert)
        not_after = await probe("127.0.0.1", port)
    finally:
        server.close()
        await server.wait_closed()
    assert isinstance(not_after, int | float)
    assert not_after > 0


async def test_snapshot_prober_uses_captured_pem_after_source_path_is_removed(
    pinned_cert: tuple[Path, Path],
) -> None:
    cert, key = pinned_cert
    certificate_pem = cert.read_text()
    server, port = await _pinned_tls_server(cert, key)
    cert.unlink()
    try:
        probe = pinned_tls_prober_from_pem(certificate_pem, source=str(cert))
        not_after = await probe("127.0.0.1", port)
    finally:
        server.close()
        await server.wait_closed()

    assert isinstance(not_after, int | float)
    assert not_after > 0


async def test_pinned_prober_refuses_a_different_certificate(
    pinned_cert: tuple[Path, Path], other_cert: tuple[Path, Path]
) -> None:
    # Deny-by-default at the transport: a server presenting anything but
    # the pinned certificate must fail the handshake.
    _pin, _ = pinned_cert
    server_cert, server_key = other_cert
    server, port = await _pinned_tls_server(server_cert, server_key)
    try:
        probe = pinned_tls_prober(_pin)
        with pytest.raises(ssl.SSLCertVerificationError):
            await probe("127.0.0.1", port)
    finally:
        server.close()
        await server.wait_closed()


async def test_default_context_refuses_the_pinned_server(pinned_cert: tuple[Path, Path]) -> None:
    # The gap this module fixes: the system trust store does not know the
    # pinned certificate, so a default-context client cannot reach the hub.
    cert, key = pinned_cert
    server, port = await _pinned_tls_server(cert, key)
    try:
        context = ssl.create_default_context()
        with pytest.raises(ssl.SSLCertVerificationError):
            await asyncio.open_connection(
                "127.0.0.1", port, ssl=context, server_hostname="127.0.0.1"
            )
    finally:
        server.close()
        await server.wait_closed()


@pytest.fixture()
def ca_signed_certificates(tmp_path: Path) -> tuple[tuple[Path, Path], ...]:
    """Issue three distinct server leaves under one CA, including an expired leaf."""
    now = datetime.datetime.now(datetime.UTC)
    issuer_key = ec.generate_private_key(ec.SECP256R1())
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fleet-test-issuer")])
    certificates = []
    for name, expires in (
        ("pinned", now + datetime.timedelta(days=1)),
        ("same-issuer-other", now + datetime.timedelta(days=1)),
        ("expired", now - datetime.timedelta(hours=1)),
    ):
        key = ec.generate_private_key(ec.SECP256R1())
        certificate = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(expires)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(True, False, False, False, True, False, False, False, False),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(
                x509.SubjectAlternativeName(
                    [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
                ),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
                critical=False,
            )
            .sign(issuer_key, hashes.SHA256())
        )
        certfile, keyfile = tmp_path / (name + ".pem"), tmp_path / (name + ".key")
        certfile.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        keyfile.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        certificates.append((certfile, keyfile))
    return tuple(certificates)


@pytest.mark.parametrize("snapshot", [False, True])
async def test_ca_signed_leaf_pin_permits_actual_mutual_tls(
    ca_signed_certificates: tuple[tuple[Path, Path], ...],
    other_cert: tuple[Path, Path],
    snapshot: bool,
) -> None:
    cert, key = ca_signed_certificates[0]
    client_cert, client_key = other_cert
    server, port, observed = await _mutual_tls_server(cert, key, client_cert)
    if snapshot:
        context = pinned_ssl_context_from_pem(
            cert.read_text(),
            source="CA-signed leaf",
            client_certificate_pem=client_cert.read_bytes(),
            client_key_pem=client_key.read_bytes(),
        )
    else:
        context = pinned_ssl_context(cert)
        context.load_cert_chain(str(client_cert), str(client_key))
    try:
        _reader, writer = await asyncio.open_connection(
            "127.0.0.1", port, ssl=context, server_hostname="127.0.0.1"
        )
        writer.close()
        await writer.wait_closed()
        await asyncio.wait_for(observed.wait(), timeout=HANG_GUARD_SECONDS)
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.parametrize("snapshot", [False, True])
async def test_ca_signed_leaf_pin_prober_reads_actual_expiry(
    ca_signed_certificates: tuple[tuple[Path, Path], ...], snapshot: bool
) -> None:
    cert, key = ca_signed_certificates[0]
    server, port = await _pinned_tls_server(cert, key)
    probe = (
        pinned_tls_prober_from_pem(cert.read_text(), source="CA-signed leaf")
        if snapshot
        else pinned_tls_prober(cert)
    )
    try:
        expires = await probe("127.0.0.1", port)
        assert expires is not None
        assert expires > datetime.datetime.now(datetime.UTC).timestamp()
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.parametrize("case", ["same-ca-other-leaf", "expired", "wrong-hostname"])
@pytest.mark.parametrize("snapshot", [False, True])
async def test_ca_signed_leaf_pinning_refuses_invalid_peer(
    ca_signed_certificates: tuple[tuple[Path, Path], ...], case: str, snapshot: bool
) -> None:
    index = 2 if case == "expired" else 0
    pinned, _ = ca_signed_certificates[index]
    cert, key = ca_signed_certificates[1 if case == "same-ca-other-leaf" else index]
    hostname = "different.invalid" if case == "wrong-hostname" else "127.0.0.1"
    context = (
        pinned_ssl_context_from_pem(pinned.read_text(), source="CA-signed leaf")
        if snapshot
        else pinned_ssl_context(pinned)
    )
    server, port = await _pinned_tls_server(cert, key)
    try:
        with pytest.raises(ssl.SSLCertVerificationError):
            await asyncio.open_connection("127.0.0.1", port, ssl=context, server_hostname=hostname)
    finally:
        server.close()
        await server.wait_closed()
