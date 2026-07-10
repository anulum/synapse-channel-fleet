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
application-layer gate ever runs. Found live in D-phase: the soak hub
switched to ``wss://`` with a pinned EC certificate and the sync daemon
could not complete the handshake. This module is the missing transport
leg: an ``ssl.SSLContext`` whose only trust anchor is the pinned
certificate, a connector that refuses to carry a pinned peer over
plaintext (fail-closed), and a TLS expiry prober for the doctor built
from the same material.
"""

from __future__ import annotations

import asyncio
import ssl
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from pathlib import Path
from typing import cast

from synapse_channel.core.multihub_transport import PING_INTERVAL
from websockets.asyncio.client import connect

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


def _verifying_context(
    *, cafile: str | None = None, certificate_pem: str | None = None, source: str
) -> ssl.SSLContext:
    """Build one certificate-anchored client context."""
    try:
        context = ssl.create_default_context(cafile=cafile, cadata=certificate_pem)
    except (OSError, ssl.SSLError) as exc:
        raise PinnedTransportError(f"pinned certificate unusable: {source}: {exc}") from exc
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def pinned_ssl_context(certfile: str | Path) -> ssl.SSLContext:
    """Build a client TLS context whose only trust anchor is the pin.

    The pinned certificate is loaded as the sole CA, so the handshake
    verifies the peer's chain against exactly that certificate — a
    different certificate, even one publicly trusted, is refused.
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


def pinned_ssl_context_from_pem(certificate_pem: str, *, source: str) -> ssl.SSLContext:
    """Build a client context from certificate bytes captured in a trust snapshot.

    Parameters
    ----------
    certificate_pem : str
        Normalised PEM certificate from the same trust generation as the
        authorisation policy.
    source : str
        Operator-facing certificate source shown in failures.

    Returns
    -------
    ssl.SSLContext
        Verifying client context independent of later file changes.

    Raises
    ------
    PinnedTransportError
        If the captured PEM cannot be loaded as a trust anchor.
    """
    return _verifying_context(certificate_pem=certificate_pem, source=source)


def _connector_for_context(context: ssl.SSLContext) -> Connector:
    """Bind one immutable TLS context into the core connector seam."""

    def _connect(uri: str) -> AbstractAsyncContextManager[object]:
        if not uri.startswith("wss://"):
            raise PinnedTransportError(f"pinned peer must be reached over wss://, refusing {uri!r}")
        return cast(
            "AbstractAsyncContextManager[object]",
            connect(uri, ssl=context, ping_interval=PING_INTERVAL),
        )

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


def pinned_connector_from_pem(certificate_pem: str, *, source: str) -> Connector:
    """Return a pinned connector from one captured trust-snapshot certificate.

    Parameters
    ----------
    certificate_pem : str
        Normalised PEM certificate captured with the policy generation.
    source : str
        Operator-facing certificate source shown in failures.

    Returns
    -------
    Connector
        Connector whose TLS context cannot drift if the source file changes.

    Raises
    ------
    PinnedTransportError
        If the captured PEM cannot be loaded as a trust anchor.
    """
    return _connector_for_context(pinned_ssl_context_from_pem(certificate_pem, source=source))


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


def pinned_tls_prober_from_pem(certificate_pem: str, *, source: str) -> TlsProber:
    """Return a TLS prober from certificates captured in a trust snapshot.

    Parameters
    ----------
    certificate_pem : str
        One or more normalised PEM certificates accepted by the generation.
    source : str
        Operator-facing certificate sources shown in failures.

    Returns
    -------
    TlsProber
        Async expiry prober using the same anchors as the live fetcher.

    Raises
    ------
    PinnedTransportError
        If the captured PEM cannot be loaded as a trust anchor.
    """
    return _tls_prober_for_context(pinned_ssl_context_from_pem(certificate_pem, source=source))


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
