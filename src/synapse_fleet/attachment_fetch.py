# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — fetch one granted attachment from a peer hub into verified custody
"""Fetch one attachment a peer hub's owner granted to this hub, and prove it arrived whole.

Core serves the object through its recipient-granted peer API: metadata, then
bounded chunks, each request checked against the source owner's exact grant.
Core leaves staging, resumption, the complete-digest check and the local commit
to the consumer. This module does those:

1. reads the metadata and refuses an object that does not match the request;
2. appends chunks to an owner-only staging file, resuming at its size when the
   same object was staged before, and refusing a chunk at the wrong offset or
   past the announced length;
3. at the end checks the length and the SHA-256 digest of the assembled bytes,
   and discards the staging when they differ;
4. hands the verified staging to an optional importer, which commits it into
   this hub's own store (``synapse_fleet.attachment_import``);
5. writes the verified bytes to a new owner-only file when an output is asked
   for, and a JSON receipt that records what was transferred, from where, when,
   and what the local hub committed.

A source refusal, a transport fault or a refused import leaves the staging in
place for a later resume. Nothing unverified is ever written to the output path
or offered to the importer.

One transfer at a time holds an object's staging: from preparation to cleanup
it keeps the exclusive lock of ``synapse_fleet.attachment_staging_lock``, so a
second transfer of the same object, from the same source or another, is refused
instead of replacing bytes the first has already verified.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import secrets
import time
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from synapse_channel.federation_api.attachments import (
    AttachmentError,
    AttachmentStore,
)

from synapse_fleet.attachment_staging_lock import StagingBusyError, staging_custody
from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    durable_unlink,
    ensure_owner_directory,
)
from synapse_fleet.journal_codec import JournalIntegrityError

RECEIPT_SCHEMA = 2
"""Version of the transfer receipt document (2: ``output`` may be null; ``local_commit``)."""

STAGING_SCHEMA = 1
"""Version of the staging record kept beside a partial object."""

AttachmentRead = Callable[..., Awaitable[dict[str, Any]]]
"""Core's ``request_attachment`` bound to one peer: ``(action, *, scope, digest, offset)``."""

Importer = Callable[[Path, dict[str, Any]], Awaitable[dict[str, Any]]]
"""Commits the verified staging into the local hub: ``(part, source metadata)`` → its record."""

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BINARY = getattr(os, "O_BINARY", 0)


class AttachmentFetchError(RuntimeError):
    """A fetch stopped; ``kind`` is ``source``, ``integrity``, ``local`` or ``import``.

    Parameters
    ----------
    message : str
        Operator-facing reason without credentials or object content.
    kind : str
        ``source`` when the peer refused or could not be reached, ``integrity``
        when the assembled bytes do not match the object, ``local`` for this
        hub's staging, output or receipt, ``import`` when the local hub did not
        commit the verified object.
    """

    def __init__(self, message: str, *, kind: str) -> None:
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True)
class FetchRequest:
    """The object to fetch and the two hubs it moves between.

    Attributes
    ----------
    source_hub_id : str
        The peer hub that holds the object and granted it.
    local_id : str
        This hub's id, the recipient the grant names.
    scope : str
        The project the object belongs to on the source.
    digest : str
        The object's lowercase SHA-256 digest.
    """

    source_hub_id: str
    local_id: str
    scope: str
    digest: str


@dataclass(frozen=True)
class FetchOutcome:
    """A completed, verified fetch.

    Attributes
    ----------
    length : int
        Bytes written to the output.
    media_type : str
        The source's media type for the object.
    chunks : int
        Chunk reads this run made.
    resumed_from : int
        Bytes already staged when this run started.
    out_path : Path | None
        The verified output file, or ``None`` when only an import was asked for.
    receipt_path : Path
        The transfer receipt.
    local_commit : dict[str, Any] | None, default=None
        The importer's record of the local commit, or ``None`` without an import.
    """

    length: int
    media_type: str
    chunks: int
    resumed_from: int
    out_path: Path | None
    receipt_path: Path
    local_commit: dict[str, Any] | None = None


@dataclass(frozen=True)
class _Staging:
    """Paths of one object's staging under the Fleet state directory."""

    directory: Path
    part: Path
    sidecar: Path
    lock: Path

    @classmethod
    def under(cls, state_dir: Path, request: FetchRequest) -> _Staging:
        """Return the staging paths of ``request`` (scope and digest are validated names)."""
        directory = state_dir / "attachments" / "staging" / request.scope
        return cls(
            directory,
            directory / f"{request.digest}.part",
            directory / f"{request.digest}.json",
            directory / f"{request.digest}.lock",
        )


def validate_request(request: FetchRequest) -> None:
    """Refuse a scope or digest that Core would refuse, before any path is built.

    Parameters
    ----------
    request : FetchRequest
        The fetch request whose scope and digest are checked.

    Raises
    ------
    AttachmentFetchError
        With kind ``local`` for an invalid scope or digest.
    """
    try:
        AttachmentStore.validate_scope(request.scope)
        AttachmentStore.validate_digest(request.digest)
    except AttachmentError as exc:
        raise AttachmentFetchError(str(exc), kind="local") from exc


def discard_staging(state_dir: Path, request: FetchRequest) -> bool:
    """Remove the staged bytes and sidecar of one object; return whether any existed.

    Parameters
    ----------
    state_dir : Path
        The Fleet state directory that holds the staging area.
    request : FetchRequest
        The object whose staging is discarded.

    Returns
    -------
    bool
        Whether staged bytes or a sidecar existed and were removed.

    Raises
    ------
    AttachmentFetchError
        With kind ``local`` while a transfer of the object holds its staging.
    """
    validate_request(request)
    staging = _Staging.under(state_dir, request)
    if not staging.directory.is_dir():
        return False
    with _custody(staging):
        existed = any(
            path.exists() or path.is_symlink() for path in (staging.part, staging.sidecar)
        )
        if existed:
            _remove(staging)
    return existed


def _custody(staging: _Staging) -> contextlib.ExitStack:
    """Return the held custody of ``staging``; refuse while another transfer holds it."""
    custody = contextlib.ExitStack()
    try:
        custody.enter_context(staging_custody(staging.lock))
    except StagingBusyError as exc:
        raise AttachmentFetchError(str(exc), kind="local") from None
    except OSError as exc:
        raise AttachmentFetchError(f"attachment staging failed: {exc}", kind="local") from exc
    return custody


async def fetch_attachment(
    request: FetchRequest,
    *,
    read: AttachmentRead,
    state_dir: Path,
    out: Path | None,
    importer: Importer | None = None,
    clock: Callable[[], float] = time.time,
) -> FetchOutcome:
    """Fetch, verify and commit one granted object; see the module docstring.

    Parameters
    ----------
    request : FetchRequest
        The object and the two hubs.
    read : AttachmentRead
        Core's peer read bound to the source's URI, credentials and TLS.
    state_dir : Path
        The Fleet state directory; staging and receipts live beneath it.
    out : Path | None
        A new file for the verified bytes; an existing path is refused. ``None``
        writes no file, and then an importer is required.
    importer : Importer | None, default=None
        Commits the verified staging into this hub's store before any output is
        written; its failure keeps the staging for a rerun.
    clock : Callable[[], float], default=time.time
        Wall clock for the receipt.

    Returns
    -------
    FetchOutcome
        What was written.

    Raises
    ------
    AttachmentFetchError
        When the source refuses, the bytes do not verify, a local write fails, or
        the importer reports a refused commit.
    """
    validate_request(request)
    if out is None and importer is None:
        raise AttachmentFetchError("nothing to do: no output and no import", kind="local")
    if out is not None and (out.exists() or out.is_symlink()):
        raise AttachmentFetchError(f"output {out} already exists", kind="local")
    started = clock()
    metadata = await _source(read, "info", request)
    staging = _Staging.under(state_dir, request)
    with _local_failures():
        _ensure_directories(staging, state_dir)
    with _custody(staging):
        with _local_failures():
            resumed_from = _prepare_staging(staging, request, metadata)
        chunks = await _download(read, request, staging, int(metadata["length"]), resumed_from)
        _verify(staging, request, int(metadata["length"]))
        local_commit = await importer(staging.part, metadata) if importer is not None else None
        if out is not None:
            _commit(staging.part, out)
        receipt = _write_receipt(
            state_dir,
            request,
            metadata,
            out=out,
            local_commit=local_commit,
            chunks=chunks,
            resumed_from=resumed_from,
            started=started,
            finished=clock(),
        )
        _remove(staging)
    return FetchOutcome(
        length=int(metadata["length"]),
        media_type=str(metadata["media_type"]),
        chunks=chunks,
        resumed_from=resumed_from,
        out_path=out,
        receipt_path=receipt,
        local_commit=local_commit,
    )


async def _source(
    read: AttachmentRead, action: str, request: FetchRequest, offset: int | None = None
) -> dict[str, Any]:
    """Make one Core peer read; a Core refusal or fault becomes a ``source`` error."""
    try:
        return await read(action, scope=request.scope, digest=request.digest, offset=offset)
    except AttachmentError as exc:
        raise AttachmentFetchError(
            f"the source did not serve the object: {exc}", kind="source"
        ) from exc


@contextlib.contextmanager
def _local_failures() -> Iterator[None]:
    """Report a local storage failure in the block as a ``local`` fetch error."""
    try:
        yield
    except (OSError, JournalIntegrityError) as exc:
        raise AttachmentFetchError(f"attachment staging failed: {exc}", kind="local") from exc


def _ensure_directories(staging: _Staging, state_dir: Path) -> None:
    """Create the owner-only directories down to the object's staging directory."""
    for directory in (
        state_dir,
        state_dir / "attachments",
        staging.directory.parent,
        staging.directory,
    ):
        ensure_owner_directory(directory, label="attachment staging directory")


def _prepare_staging(staging: _Staging, request: FetchRequest, metadata: dict[str, Any]) -> int:
    """Return the bytes already staged for this same object, discarding any other object's."""
    sidecar = {
        "schema": STAGING_SCHEMA,
        "source_hub_id": request.source_hub_id,
        "scope": request.scope,
        "digest": request.digest,
        "length": metadata["length"],
    }
    if _read_sidecar(staging.sidecar) != sidecar or staging.part.is_symlink():
        _remove(staging)
    staged = staging.part.stat().st_size if staging.part.exists() else 0
    if staged > int(metadata["length"]):
        _remove(staging)
        staged = 0
    if staged == 0:
        atomic_replace_bytes(
            staging.sidecar,
            json.dumps(sidecar, sort_keys=True).encode("utf-8"),
            label="attachment staging record",
        )
    return staged


def _read_sidecar(path: Path) -> object:
    """Return the staged object's record, or ``None`` when absent or unreadable."""
    try:
        return json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None


async def _download(
    read: AttachmentRead, request: FetchRequest, staging: _Staging, length: int, offset: int
) -> int:
    """Append chunks from ``offset`` until the source says EOF; return the chunk count."""
    chunks = 0
    while True:
        chunk = await _source(read, "read", request, offset)
        body = chunk["body"]
        if chunk["offset"] != offset or offset + len(body) > length:
            raise AttachmentFetchError(
                "the source sent a chunk outside the announced object", kind="integrity"
            )
        _append(staging.part, body)
        offset += len(body)
        chunks += 1
        if chunk["eof"]:
            return chunks


def _append(path: Path, body: bytes) -> None:
    """Append one chunk to the staging file and flush it to disk."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | _NOFOLLOW | _BINARY
    try:
        descriptor = os.open(path, flags, 0o600)
        try:
            os.write(descriptor, body)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise AttachmentFetchError(f"attachment staging write failed: {exc}", kind="local") from exc


def _verify(staging: _Staging, request: FetchRequest, length: int) -> None:
    """Check the assembled length and digest; discard the staging when either differs."""
    digest = hashlib.sha256()
    size = 0
    with staging.part.open("rb") as handle:
        while block := handle.read(1 << 16):
            digest.update(block)
            size += len(block)
    if size != length or digest.hexdigest() != request.digest:
        _remove(staging)
        raise AttachmentFetchError(
            f"the assembled object does not match its length or digest ({size} of {length} bytes)",
            kind="integrity",
        )


def _commit(part: Path, out: Path) -> None:
    """Copy the verified staging to a new owner-only output file and flush it."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY
    try:
        descriptor = os.open(out, flags, 0o600)
        try:
            with part.open("rb") as source:
                while block := source.read(1 << 16):
                    os.write(descriptor, block)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise AttachmentFetchError(f"writing {out} failed: {exc}", kind="local") from exc


def _write_receipt(
    state_dir: Path,
    request: FetchRequest,
    metadata: dict[str, Any],
    *,
    out: Path | None,
    local_commit: dict[str, Any] | None,
    chunks: int,
    resumed_from: int,
    started: float,
    finished: float,
) -> Path:
    """Write the transfer receipt atomically and return its path."""
    directory = state_dir / "attachments" / "receipts"
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(finished))
    # Two transfers of one object can finish in the same second; a receipt is never replaced.
    path = directory / f"{request.digest}-{stamp}-{secrets.token_hex(8)}.json"
    document = {
        "schema": RECEIPT_SCHEMA,
        "source_hub_id": request.source_hub_id,
        "recipient_hub_id": request.local_id,
        "scope": request.scope,
        "digest": request.digest,
        "length": metadata["length"],
        "media_type": metadata["media_type"],
        "provenance": metadata["provenance"],
        "source_expires_at": metadata["expires_at"],
        "chunks": chunks,
        "resumed_from": resumed_from,
        "started_at": started,
        "finished_at": finished,
        "verified": True,
        "output": str(out) if out is not None else None,
        "local_commit": local_commit,
    }
    try:
        ensure_owner_directory(directory, label="attachment receipt directory")
        atomic_replace_bytes(
            path,
            json.dumps(document, indent=2, sort_keys=True).encode("utf-8"),
            label="attachment transfer receipt",
        )
    except (OSError, JournalIntegrityError) as exc:
        raise AttachmentFetchError(
            f"writing the transfer receipt failed: {exc}", kind="local"
        ) from exc
    return path


def _remove(staging: _Staging) -> None:
    """Remove the staged bytes and sidecar of one object."""
    try:
        durable_unlink(staging.part, label="attachment staging", missing_ok=True)
        durable_unlink(staging.sidecar, label="attachment staging record", missing_ok=True)
    except JournalIntegrityError as exc:
        raise AttachmentFetchError(
            f"removing attachment staging failed: {exc}", kind="local"
        ) from exc
