# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — owned real peer refusal fixtures
"""Own finite HTTP and WebSocket refusal endpoints for public diagnostic tests."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator

from websockets.asyncio.server import ServerConnection, serve
from websockets.http11 import Request, Response

from hang_guard import HANG_GUARD_SECONDS


@contextlib.asynccontextmanager
async def refusal_peer(
    *, http_status: int | None = None, close_code: int | None = 4010, reason: str = "superseded"
) -> AsyncIterator[str]:
    """Serve one actual refusal and close every owned handler under a deadline.

    Parameters
    ----------
    http_status : int | None
        HTTP upgrade refusal; None accepts the upgrade and refuses the pull.
    close_code : int | None
        Received close code, or None for a dropped transport without a close frame.
    reason : str
        Controlled peer reason used only in this owned endpoint.
    """

    async def handler(connection: ServerConnection) -> None:
        """Read the real pull frame, then refuse through the actual protocol transport."""
        await asyncio.wait_for(connection.recv(), timeout=HANG_GUARD_SECONDS)
        if close_code is None:
            connection.transport.abort()
        else:
            await connection.close(code=close_code, reason=reason)

    def handshake(connection: ServerConnection, _request: Request) -> Response | None:
        """Return a real HTTP refusal without exposing its body through Fleet diagnosis."""
        if http_status is None:
            return None
        return connection.respond(
            http_status, "403 authentication text from unrelated peer failure."
        )

    server = await serve(
        handler,
        "127.0.0.1",
        0,
        process_request=handshake,
        close_timeout=HANG_GUARD_SECONDS,
        open_timeout=HANG_GUARD_SECONDS,
    )
    try:
        assert len(server.sockets) == 1
        yield f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    finally:
        server.close()
        await asyncio.wait_for(server.wait_closed(), timeout=HANG_GUARD_SECONDS)
