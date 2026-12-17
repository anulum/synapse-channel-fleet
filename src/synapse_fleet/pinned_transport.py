# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — pinned client-side TLS for followed peers
"""Client TLS material that trusts exactly one pinned certificate.

Federated hubs commonly present privately issued certificates (the
operator ceremony pins the exact certificate; no public CA is involved),
but the core transport's default connector negotiates ``wss://`` against
the system trust store — a pinned self-signed peer is refused before the
application-layer gate ever runs. The sync daemon could not complete the
handshake when a followed hub switched to ``wss://`` with a pinned EC
certificate. This module supplies an ``ssl.SSLContext`` whose only trust
anchor is the pinned certificate, a connector that refuses to carry a
pinned peer over plaintext (fail-closed), and a TLS expiry prober for
the doctor built from the same material.
"""

from __future__ import annotations

import asyncio
import os
import ssl
import tempfile
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from pathlib import Path
from typing import cast

from synapse_channel.federation_api.peers import (
    PING_INTERVAL,
)
from websockets.asyncio.client import ClientConnection, connect

from synapse_fleet.doctor import TlsProber, not_after_from_cert

Connector = Callable[[str], AbstractAsyncContextManager[object]]
"""Transport connector shape accepted by the core's fetcher seam."""

__all__ = [
    "Connector",
    "PinnedTransportError",
    "pinned_connector",
    "pinned_connector_from_pem",
    "pinned_ssl_context",
    "pinned_ssl_context_from_pem",
    "pinned_tls_prober",
    "pinned_tls_prober_from_pem",
]


class PinnedTransportError(RuntimeError):
    """The pinned certificate cannot back a TLS connection."""


def _write_private_material(path: Path, material: bytes) -> None:
    """Create one mode-0600 file inside a fresh private staging directory."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        view = memoryview(material)
        written = 0
        while written < len(view):
            written += os.write(descriptor, view[written:])
    finally:
        os.close(descriptor)


def _load_client_identity(
    context: ssl.SSLContext,
    *,
    client_certificate_pem: bytes | None,
    client_key_pem: bytes | None,
) -> None:
    """Load captured client identity bytes without reopening operator paths."""
    if (client_certificate_pem is None) != (client_key_pem is None):
        raise PinnedTransportError(
            "client certificate and private key material must be provided together"
        )
    if client_certificate_pem is None or client_key_pem is None:
        return
    try:
        with tempfile.TemporaryDirectory(prefix="synapse-fleet-client-identity-") as directory:
            private_directory = Path(directory)
            certificate_path = private_directory / "client-certificate.pem"
            private_key_path = private_directory / "client-key.pem"
            _write_private_material(certificate_path, client_certificate_pem)
            _write_private_material(private_key_path, client_key_pem)
            context.load_cert_chain(str(certificate_path), str(private_key_path))
    except (OSError, ssl.SSLError) as exc:
        raise PinnedTransportError(f"client identity unusable: {exc}") from exc


def _verifying_context(
    *,
    cafile: str | None = None,
    certificate_pem: str | None = None,
    source: str,
    client_certificate_pem: bytes | None = None,
    client_key_pem: bytes | None = None,
) -> ssl.SSLContext:
    """Build one certificate-anchored client context."""
    try:
        context = ssl.create_default_context(cafile=cafile, cadata=certificate_pem)
    except (OSError, ssl.SSLError) as exc:
        raise PinnedTransportError(f"pinned certificate unusable: {source}: {exc}") from exc
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    _load_client_identity(
        context,
        client_certificate_pem=client_certificate_pem,
        client_key_pem=client_key_pem,
    )
    return context


def pinned_ssl_context(certfile: str | Path) -> ssl.SSLContext:
    """Build a client TLS context whose only trust anchor is the pin.

    The pinned certificate is the explicit trust anchor, including a leaf
    signed by a separate CA. Partial-chain verification ends at that pin;
    a different certificate, even one issued by the same CA, is refused.
    Hostname checking stays on: the pinned certificate must carry the
    peer's name or address in its SAN.

    Parameters
    ----------
    certfile : str | Path
        Path to the pinned PEM certificate.

    Returns
    -------
    ssl.SSLContext
        Verifying client context (``CERT_REQUIRED``, hostname checked).

    Raises
    ------
    PinnedTransportError
        If the certificate file is missing, unreadable, or not a
        loadable certificate.
    """
    return _verifying_context(cafile=str(certfile), source=str(certfile))


def pinned_ssl_context_from_pem(
    certificate_pem: str,
    *,
    source: str,
    client_certificate_pem: bytes | None = None,
    client_key_pem: bytes | None = None,
) -> ssl.SSLContext:
    """Build a client context from certificate bytes captured in a trust snapshot.

    Parameters
    ----------
    certificate_pem : str
        Normalised PEM certificate from the same trust generation as the
        authorisation policy.
    source : str
        Operator-facing certificate source shown in failures.
    client_certificate_pem : bytes | None, default=None
        Captured PEM client certificate presented for mutual TLS; given together
        with ``client_key_pem``, or neither.
    client_key_pem : bytes | None, default=None
        Captured PEM private key of the client certificate; given together with
        ``client_certificate_pem``, or neither.

    Returns
    -------
    ssl.SSLContext
        Verifying client context independent of later file changes.

    Raises
    ------
    PinnedTransportError
        If the captured PEM cannot be loaded as a trust anchor.
    """
    return _verifying_context(
        certificate_pem=certificate_pem,
        source=source,
        client_certificate_pem=client_certificate_pem,
        client_key_pem=client_key_pem,
    )


def _connector_for_context(context: ssl.SSLContext) -> Connector:
    """Bind one immutable TLS context into the core connector seam."""

    @asynccontextmanager
    async def _session(
        manager: AbstractAsyncContextManager[ClientConnection],
    ) -> AsyncIterator[object]:
        async with manager as connection:
            try:
                yield connection
            finally:
                try:
                    await connection.close()
                finally:
                    # Peer EOF may finish WebSocket shutdown before the SSL
                    # transport is marked closed. Close our owned transport
                    # explicitly while the event loop is still running.
                    connection.transport.close()

    def _connect(uri: str) -> AbstractAsyncContextManager[object]:
        if not uri.startswith("wss://"):
            raise PinnedTransportError(f"pinned peer must be reached over wss://, refusing {uri!r}")
        return _session(connect(uri, ssl=context, ping_interval=PING_INTERVAL))

    return _connect


def pinned_connector(
    certfile: str | Path,
) -> Connector:
    """Return a transport connector that only speaks pinned TLS.

    Drop-in for the core transport's ``connector`` seam: the returned
    callable opens ``wss://`` connections verified against the pinned
    certificate and refuses any other scheme — a peer the operator
    pinned must never be reached over plaintext (fail-closed rather
    than silently unprotected).

    Parameters
    ----------
    certfile : str | Path
        Path to the pinned PEM certificate.

    Returns
    -------
    Connector
        Connector callable ``(uri) -> AbstractAsyncContextManager``.

    Raises
    ------
    PinnedTransportError
        If the certificate cannot back a context (raised eagerly, not
        on first connect).
    """
    return _connector_for_context(pinned_ssl_context(certfile))


def pinned_connector_from_pem(
    certificate_pem: str,
    *,
    source: str,
    client_certificate_pem: bytes | None = None,
    client_key_pem: bytes | None = None,
) -> Connector:
    """Return a pinned connector from one captured trust-snapshot certificate.

    Parameters
    ----------
    certificate_pem : str
        Normalised PEM certificate captured with the policy generation.
    source : str
        Operator-facing certificate source shown in failures.
    client_certificate_pem : bytes | None, default=None
        Captured PEM client certificate presented for mutual TLS; given together
        with ``client_key_pem``, or neither.
    client_key_pem : bytes | None, default=None
        Captured PEM private key of the client certificate; given together with
        ``client_certificate_pem``, or neither.

    Returns
    -------
    Connector
        Connector whose TLS context cannot drift if the source file changes.

    Raises
    ------
    PinnedTransportError
        If the captured PEM cannot be loaded as a trust anchor.
    """
    return _connector_for_context(
        pinned_ssl_context_from_pem(
            certificate_pem,
            source=source,
            client_certificate_pem=client_certificate_pem,
            client_key_pem=client_key_pem,
        )
    )


def pinned_tls_prober(
    certfile: str | Path,
) -> TlsProber:
    """Return a doctor TLS prober verifying against the pinned certificate.

    The doctor's default prober verifies against the system trust store,
    so a pinned private peer records a probe failure instead of its real
    expiry. This prober performs the same ``notAfter`` read through the
    pinned context, giving the doctor a true expiry warning window for
    privately pinned peers.

    Parameters
    ----------
    certfile : str | Path
        Path to the pinned PEM certificate.

    Returns
    -------
    TlsProber
        Async callable ``(host, port) -> float | None`` compatible with
        the doctor's ``tls_prober`` seam.

    Raises
    ------
    PinnedTransportError
        If the certificate cannot back a context (raised eagerly).
    """
    return _tls_prober_for_context(pinned_ssl_context(certfile))


def pinned_tls_prober_from_pem(
    certificate_pem: str,
    *,
    source: str,
    client_certificate_pem: bytes | None = None,
    client_key_pem: bytes | None = None,
) -> TlsProber:
    """Return a TLS prober from certificates captured in a trust snapshot.

    Parameters
    ----------
    certificate_pem : str
        One or more normalised PEM certificates accepted by the generation.
    source : str
        Operator-facing certificate sources shown in failures.
    client_certificate_pem : bytes | None, default=None
        Captured PEM client certificate presented for mutual TLS; given together
        with ``client_key_pem``, or neither.
    client_key_pem : bytes | None, default=None
        Captured PEM private key of the client certificate; given together with
        ``client_certificate_pem``, or neither.

    Returns
    -------
    TlsProber
        Async expiry prober using the same anchors as the live fetcher.

    Raises
    ------
    PinnedTransportError
        If the captured PEM cannot be loaded as a trust anchor.
    """
    return _tls_prober_for_context(
        pinned_ssl_context_from_pem(
            certificate_pem,
            source=source,
            client_certificate_pem=client_certificate_pem,
            client_key_pem=client_key_pem,
        )
    )


def _tls_prober_for_context(context: ssl.SSLContext) -> TlsProber:
    """Bind one immutable TLS context into the doctor prober seam."""

    async def _probe(host: str, port: int) -> float | None:
        reader, writer = await asyncio.open_connection(
            host, port, ssl=context, server_hostname=host
        )
        try:
            ssl_object = writer.get_extra_info("ssl_object")
            cert = cast("dict[str, object] | None", ssl_object.getpeercert())
        finally:
            writer.close()
            await writer.wait_closed()
        return not_after_from_cert(cert)

    return _probe
