# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — commit a verified fetched attachment into this hub's own Core store
"""Commit one verified object into the local hub's attachment store.

Core lets only a member of a project write to that project's store, so an object
of project ``P`` is committed by ``P/<agent>``, the identity the ``local_hub``
configuration names. The upload is Core's signed sequence on one connection:
``attachment_begin`` (length, media type, provenance, expiry), one
``attachment_chunk`` per 32 KiB at the exact next offset, then
``attachment_commit``, which re-hashes the bytes on the hub. A failure after the
begin sends ``attachment_abort`` for the upload before it is reported. An object
the local store already holds is reported as ``already_present``, so a rerun is
safe.

The provenance on this hub is ``fleet-transfer:<source hub id>``; the source's own
provenance is kept in the transfer receipt. The local expiry is the source's,
capped at Core's 365-day bound on this hub's clock.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from synapse_channel.federation_api.attachments import (
    MAX_CHUNK_BYTES,
)
from synapse_channel.federation_api.identity import (
    IdentityKeyError,
    load_signing_key,
)
from synapse_channel.federation_api.protocol import (
    MessageType,
    SynapseAgent,
)
from websockets.exceptions import WebSocketException

from synapse_fleet.attachment_fetch import AttachmentFetchError, FetchRequest
from synapse_fleet.fleet_config import (
    FleetConfigError,
    LocalHubConfig,
    require_secure_local_hub_uri,
)
from synapse_fleet.safe_input_files import UnsafeInputFileError, read_owner_only_file_nofollow

MAX_LOCAL_LIFETIME_SECONDS = 365 * 86400
"""Core's ceiling on an attachment's lifetime, measured on the committing hub."""

ALREADY_EXISTS = "attachment already exists"
"""Core's refusal of a begin for an object the scope already holds."""

_MAX_CREDENTIAL_BYTES = 65_536

AttachmentUpload = Callable[..., Awaitable[dict[str, Any]]]
"""One signed request to the local hub: ``(kind, **fields)`` → its result frame."""


@dataclass(frozen=True)
class LocalHubCredentials:
    """The secrets of the importing identity, read before any transfer starts.

    Attributes
    ----------
    token : str | None
        Bearer token, or ``None`` for a hub without tokens.
    message_auth_key_id : str
        Per-message key id the local hub enrolled.
    message_auth_secret : bytes
        Per-message HMAC secret.
    """

    token: str | None
    message_auth_key_id: str
    message_auth_secret: bytes

    def __repr__(self) -> str:
        """Name the key id only; never render a secret."""
        return f"LocalHubCredentials(message_auth_key_id={self.message_auth_key_id!r})"


@dataclass(frozen=True)
class LocalCommit:
    """What the local hub holds after an import.

    Attributes
    ----------
    state : str
        ``committed``, or ``already_present`` when the store already held the object.
    identity : str
        The identity that committed (or would have committed) the object.
    scope : str
        The object's project.
    digest : str
        The object's SHA-256 digest.
    length : int
        Bytes in the object.
    media_type : str | None
        The committed media type; ``None`` when the object was already present.
    provenance : str | None
        The committed provenance; ``None`` when the object was already present.
    expires_at : float | None
        The committed expiry; ``None`` when the object was already present.
    """

    state: str
    identity: str
    scope: str
    digest: str
    length: int
    media_type: str | None
    provenance: str | None
    expires_at: float | None

    def to_json(self) -> dict[str, Any]:
        """Return the receipt and operator form of this commit."""
        return {
            "state": self.state,
            "identity": self.identity,
            "scope": self.scope,
            "digest": self.digest,
            "length": self.length,
            "media_type": self.media_type,
            "provenance": self.provenance,
            "expires_at": self.expires_at,
        }


def import_provenance(source_hub_id: str) -> str:
    """Return the provenance an imported object carries on this hub."""
    return f"fleet-transfer:{source_hub_id}"


def _read_text(path: Path, label: str) -> str:
    """Read one owner-only single-line credential, never rendering its content."""
    try:
        raw = read_owner_only_file_nofollow(path, label=label, max_bytes=_MAX_CREDENTIAL_BYTES)
        value = raw.decode("utf-8").rstrip("\r\n")
    except UnsafeInputFileError as exc:
        raise FleetConfigError(str(exc)) from None
    except UnicodeDecodeError:
        raise FleetConfigError(f"{label} must contain UTF-8 text") from None
    except OSError:
        raise FleetConfigError(f"{label} could not be read") from None
    if not value or any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise FleetConfigError(f"{label} must hold one line without control characters")
    return value


def read_local_hub_credentials(local: LocalHubConfig) -> LocalHubCredentials:
    """Read and check the importing identity's token, per-message key and identity key.

    Parameters
    ----------
    local : LocalHubConfig
        The validated ``local_hub`` section.

    Returns
    -------
    LocalHubCredentials
        The token and per-message key; the identity key is only checked here,
        the agent loads it itself.

    Raises
    ------
    FleetConfigError
        When a file is missing, not owner-only, malformed, or the identity key is
        not an Ed25519 PEM key. Diagnostics name files, never their content.
    """
    token = (
        _read_text(local.token_file, "local_hub token_file")
        if local.token_file is not None
        else None
    )
    key_id, separator, secret = _read_text(
        local.message_auth_key_file, "local_hub message_auth_key_file"
    ).partition(":")
    if not separator or not key_id.strip() or not secret or key_id != key_id.strip():
        raise FleetConfigError("local_hub message_auth_key_file must hold one KEY_ID:SECRET line")
    if local.identity is not None:
        try:
            load_signing_key(local.identity.key_file)
        except IdentityKeyError as exc:
            raise FleetConfigError(f"local_hub identity key_file is unusable: {exc}") from None
    return LocalHubCredentials(
        token=token, message_auth_key_id=key_id, message_auth_secret=secret.encode("utf-8")
    )


def _import_error(message: str) -> AttachmentFetchError:
    """Return an ``import`` failure."""
    return AttachmentFetchError(message, kind="import")


@contextlib.asynccontextmanager
async def local_hub_session(
    local: LocalHubConfig,
    credentials: LocalHubCredentials,
    identity: str,
    *,
    timeout: float,
) -> AsyncIterator[AttachmentUpload]:
    """Connect ``identity`` to the local hub and yield its signed request function.

    Parameters
    ----------
    local : LocalHubConfig
        The local hub's URI and identity key.
    credentials : LocalHubCredentials
        The importing identity's token and per-message key.
    identity : str
        ``<scope>/<agent>`` for the object's project.
    timeout : float
        Seconds for the connection and for each result.

    Yields
    ------
    AttachmentUpload
        ``upload(kind, **fields)`` returning the hub's result frame. A hub-side
        refusal arrives as a frame with ``ok`` false.

    Raises
    ------
    AttachmentFetchError
        With kind ``import`` when the hub does not accept the identity, the
        connection drops, or a result does not arrive in time.
    FleetConfigError
        Before any connection, when ``local`` is a plaintext ``ws://`` endpoint
        outside loopback (the token and the bytes would travel unencrypted).
    """
    require_secure_local_hub_uri(local.uri)
    frames: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    async def collect(frame: dict[str, Any]) -> None:
        if frame.get("type") in {MessageType.ATTACHMENT_RESULT, MessageType.ERROR}:
            frames.put_nowait(frame)

    agent = SynapseAgent(
        identity,
        collect,
        uri=local.uri,
        verbose=False,
        token=credentials.token,
        per_message_auth_key_id=credentials.message_auth_key_id,
        per_message_auth_secret=credentials.message_auth_secret,
        identity_key_path=str(local.identity.key_file) if local.identity is not None else None,
        identity_key_id=local.identity.key_id if local.identity is not None else "",
        machine_identity=False,
        persist_lease_epochs=False,
    )
    connection = asyncio.create_task(agent.connect())
    ready = asyncio.create_task(agent.wait_until_ready(timeout))
    try:
        await asyncio.wait({connection, ready}, return_when=asyncio.FIRST_COMPLETED)
        if not ready.done() or not ready.result():
            raise _import_error(f"the local hub did not accept {identity}")

        async def upload(kind: str, **fields: Any) -> dict[str, Any]:
            try:
                await agent.send_attachment(kind, **fields)
            except (ValueError, OSError, WebSocketException) as exc:
                raise _import_error(f"the local hub cannot take the attachment: {exc}") from exc
            try:
                return await asyncio.wait_for(_result_of(frames, kind), timeout)
            except TimeoutError:
                raise _import_error(f"the local hub sent no result for {kind}") from None

        yield upload
    finally:
        # The outcome is already decided; closing the connection must not replace it.
        ready.cancel()
        agent.running = False
        connection.cancel()
        await asyncio.gather(connection, ready, return_exceptions=True)


async def _result_of(frames: asyncio.Queue[dict[str, Any]], kind: str) -> dict[str, Any]:
    """Return the next result of ``kind``; a hub error frame refuses the request."""
    while True:
        frame = await frames.get()
        if frame.get("type") == MessageType.ERROR:
            return {"operation": kind, "ok": False, "error": str(frame.get("payload", "error"))}
        if frame.get("operation") == kind:
            return frame


def _refused(result: dict[str, Any], step: str) -> AttachmentFetchError | None:
    """Return the failure a result frame reports, or ``None`` when it succeeded."""
    if result.get("ok") is True:
        return None
    return _import_error(f"the local hub refused the {step}: {result.get('error', 'refused')}")


async def commit_to_local_hub(
    part: Path,
    request: FetchRequest,
    metadata: dict[str, Any],
    *,
    identity: str,
    upload: AttachmentUpload,
    clock: Callable[[], float] = time.time,
) -> LocalCommit:
    """Upload the verified bytes at ``part`` and commit them; see the module docstring.

    Parameters
    ----------
    part : Path
        The verified staging file.
    request : FetchRequest
        The object and its source.
    metadata : dict[str, Any]
        The source's metadata (length, media type, expiry).
    identity : str
        The committing identity, ``<scope>/<agent>``.
    upload : AttachmentUpload
        Signed request function on one local-hub connection.
    clock : Callable[[], float], default=time.time
        This hub's wall clock, for the expiry cap.

    Returns
    -------
    LocalCommit
        ``committed`` with the hub's metadata, or ``already_present``.

    Raises
    ------
    AttachmentFetchError
        With kind ``import`` when the local hub refuses any step or reports
        metadata that differs from the object.
    """
    length = int(metadata["length"])
    scope, digest = request.scope, request.digest
    begin = await upload(
        MessageType.ATTACHMENT_BEGIN,
        scope=scope,
        digest=digest,
        length=length,
        media_type=str(metadata["media_type"]),
        provenance=import_provenance(request.source_hub_id),
        expires_at=min(float(metadata["expires_at"]), clock() + MAX_LOCAL_LIFETIME_SECONDS),
    )
    if begin.get("ok") is not True and begin.get("error") == ALREADY_EXISTS:
        return LocalCommit("already_present", identity, scope, digest, length, None, None, None)
    refusal = _refused(begin, "upload")
    if refusal is not None:
        raise refusal
    upload_id = str(begin["upload_id"])
    try:
        committed = await _send_bytes(part, scope, upload_id, upload)
    except AttachmentFetchError:
        with contextlib.suppress(AttachmentFetchError):
            await upload(MessageType.ATTACHMENT_ABORT, scope=scope, upload_id=upload_id)
        raise
    if (committed.get("digest"), committed.get("length")) != (digest, length):
        raise _import_error("the local hub committed metadata that differs from the object")
    return LocalCommit(
        "committed",
        identity,
        scope,
        digest,
        length,
        str(committed["media_type"]),
        str(committed["provenance"]),
        float(committed["expires_at"]),
    )


async def _send_bytes(
    part: Path, scope: str, upload_id: str, upload: AttachmentUpload
) -> dict[str, Any]:
    """Send every chunk at its exact offset, commit, and return the hub's metadata."""
    offset = 0
    with part.open("rb") as handle:
        while block := handle.read(MAX_CHUNK_BYTES):
            result = await upload(
                MessageType.ATTACHMENT_CHUNK,
                scope=scope,
                upload_id=upload_id,
                offset=offset,
                body=base64.b64encode(block).decode("ascii"),
            )
            refusal = _refused(result, f"chunk at offset {offset}")
            if refusal is not None:
                raise refusal
            offset += len(block)
            if result.get("received") != offset:
                raise _import_error(f"the local hub acknowledged a different length at {offset}")
    result = await upload(MessageType.ATTACHMENT_COMMIT, scope=scope, upload_id=upload_id)
    refusal = _refused(result, "commit")
    if refusal is not None:
        raise refusal
    committed = result.get("metadata")
    if not isinstance(committed, dict):
        raise _import_error("the local hub committed without metadata")
    return committed
