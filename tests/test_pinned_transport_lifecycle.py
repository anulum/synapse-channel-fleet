# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real pinned TLS transport ownership
"""Close real TLS transports after peer EOF, body failure and cancellation."""

import asyncio
import ssl
import subprocess
from pathlib import Path

import pytest
from websockets.asyncio.client import ClientConnection
from websockets.asyncio.server import ServerConnection, serve
from websockets.exceptions import ConnectionClosedOK

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.pinned_transport import pinned_connector, pinned_connector_from_pem


@pytest.fixture
def certificate(tmp_path: Path) -> tuple[Path, Path]:
    cert = tmp_path / "peer.pem"
    key = tmp_path / "peer.key"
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
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


@pytest.mark.parametrize("snapshot", [False, True])
@pytest.mark.parametrize("exit_kind", ["peer", "body-error", "cancel"])
async def test_pinned_session_closes_owned_transport(
    certificate: tuple[Path, Path], snapshot: bool, exit_kind: str
) -> None:
    """Verify the TLS transport and WebSocket close handshake on every exit."""
    cert, key = certificate
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    entered = asyncio.Event()
    connections: list[ClientConnection] = []

    async def handler(connection: ServerConnection) -> None:
        try:
            if exit_kind == "peer":
                await connection.close()
            else:
                await connection.wait_closed()
        finally:
            connection.transport.close()

    connector = (
        pinned_connector_from_pem(cert.read_text(), source="lifecycle test pin")
        if snapshot
        else pinned_connector(cert)
    )
    async with serve(handler, "127.0.0.1", 0, ssl=context) as server:
        port = server.sockets[0].getsockname()[1]

        async def session() -> None:
            async with connector(f"wss://127.0.0.1:{port}") as connection:
                assert isinstance(connection, ClientConnection)
                connections.append(connection)
                entered.set()
                if exit_kind == "peer":
                    await connection.wait_closed()
                elif exit_kind == "body-error":
                    raise ValueError("body failed")
                else:
                    await asyncio.Event().wait()

        task = asyncio.create_task(session())
        await asyncio.wait_for(entered.wait(), timeout=HANG_GUARD_SECONDS)
        if exit_kind == "cancel":
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        elif exit_kind == "body-error":
            with pytest.raises(ValueError, match="body failed"):
                await task
        else:
            await task
        assert len(connections) == 1
        assert connections[0].transport.is_closing()
        with pytest.raises(ConnectionClosedOK) as closed:
            await asyncio.wait_for(connections[0].recv(), timeout=5)
        assert closed.value.rcvd is not None
        assert closed.value.rcvd.code == 1000
