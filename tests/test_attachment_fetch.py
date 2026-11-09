# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — attachment fetch staging, resume, verification and receipt tests
"""A fetch commits only verified bytes, resumes the same object, and records what it did."""

from __future__ import annotations

import asyncio
import hashlib
import json
import stat
from pathlib import Path
from typing import Any

import pytest
from synapse_channel.core.attachment_store import AttachmentError

from synapse_fleet import attachment_fetch
from synapse_fleet.attachment_fetch import (
    AttachmentFetchError,
    FetchRequest,
    discard_staging,
    fetch_attachment,
)
from synapse_fleet.journal_codec import JournalIntegrityError

BODY = b"granted object bytes " * 5
DIGEST = hashlib.sha256(BODY).hexdigest()
SCOPE = "PROJECT"
CHUNK = 40


def _request(digest: str = DIGEST, scope: str = SCOPE) -> FetchRequest:
    return FetchRequest(source_hub_id="hub-a", local_id="hub-b", scope=scope, digest=digest)


class _Source:
    """A stand-in for Core's peer read that serves ``body`` in fixed chunks."""

    def __init__(
        self,
        body: bytes = BODY,
        *,
        length: int | None = None,
        refuse_at: int | None = None,
        chunks: list[dict[str, Any]] | None = None,
    ) -> None:
        self.body = body
        self.length = len(body) if length is None else length
        self.refuse_at = refuse_at
        self.chunks = chunks
        self.calls: list[tuple[str, int | None]] = []

    async def __call__(
        self, action: str, *, scope: str, digest: str, offset: int | None
    ) -> dict[str, Any]:
        self.calls.append((action, offset))
        if action == "info":
            return {
                "scope": scope,
                "digest": digest,
                "length": self.length,
                "media_type": "application/octet-stream",
                "provenance": "claim:test",
                "expires_at": 9_999_999_999.0,
            }
        assert offset is not None
        if self.refuse_at is not None and offset >= self.refuse_at:
            raise AttachmentError("attachment unavailable")
        if self.chunks is not None:
            return self.chunks.pop(0)
        part = self.body[offset : offset + CHUNK]
        return {"offset": offset, "body": part, "eof": offset + len(part) >= len(self.body)}


async def _fetch(tmp_path: Path, source: _Source, **kwargs: Any) -> attachment_fetch.FetchOutcome:
    return await fetch_attachment(
        kwargs.pop("request", _request()),
        read=source,
        state_dir=tmp_path / "state",
        out=kwargs.pop("out", tmp_path / "object.bin"),
        clock=lambda: 1_800_000_000.0,
        **kwargs,
    )


def _staging(tmp_path: Path) -> Path:
    return tmp_path / "state" / "attachments" / "staging" / SCOPE


async def test_a_fresh_fetch_writes_verified_bytes_and_a_receipt(tmp_path: Path) -> None:
    source = _Source()
    outcome = await _fetch(tmp_path, source)
    assert (tmp_path / "object.bin").read_bytes() == BODY
    assert stat.S_IMODE((tmp_path / "object.bin").stat().st_mode) == 0o600
    assert (outcome.length, outcome.chunks, outcome.resumed_from) == (len(BODY), 3, 0)
    receipt = json.loads(outcome.receipt_path.read_text(encoding="utf-8"))
    assert receipt["verified"] is True
    assert (receipt["source_hub_id"], receipt["recipient_hub_id"]) == ("hub-a", "hub-b")
    assert (receipt["digest"], receipt["length"], receipt["chunks"]) == (DIGEST, len(BODY), 3)
    assert receipt["output"] == str(tmp_path / "object.bin")
    assert stat.S_IMODE(outcome.receipt_path.stat().st_mode) == 0o600
    assert list(_staging(tmp_path).iterdir()) == [_staging(tmp_path) / f"{DIGEST}.lock"]
    assert source.calls == [("info", None), ("read", 0), ("read", 40), ("read", 80)]


async def test_a_rerun_resumes_at_the_staged_size(tmp_path: Path) -> None:
    with pytest.raises(AttachmentFetchError) as refused:
        await _fetch(tmp_path, _Source(refuse_at=CHUNK))
    assert refused.value.kind == "source"
    assert (_staging(tmp_path) / f"{DIGEST}.part").read_bytes() == BODY[:CHUNK]
    assert not (tmp_path / "object.bin").exists()
    source = _Source()
    outcome = await _fetch(tmp_path, source)
    assert (outcome.resumed_from, outcome.chunks) == (CHUNK, 2)
    assert source.calls[1] == ("read", CHUNK)
    assert (tmp_path / "object.bin").read_bytes() == BODY


async def test_a_changed_object_or_an_oversized_staging_starts_again(tmp_path: Path) -> None:
    with pytest.raises(AttachmentFetchError):
        await _fetch(tmp_path, _Source(refuse_at=CHUNK))
    other = _Source(length=len(BODY) + 1, refuse_at=0)
    with pytest.raises(AttachmentFetchError):
        await _fetch(tmp_path, other)
    assert (_staging(tmp_path) / f"{DIGEST}.part").exists() is False
    with pytest.raises(AttachmentFetchError):
        await _fetch(tmp_path, _Source(refuse_at=CHUNK))
    (_staging(tmp_path) / f"{DIGEST}.part").write_bytes(BODY + b"extra")
    outcome = await _fetch(tmp_path, _Source())
    assert outcome.resumed_from == 0


async def test_an_unreadable_record_or_a_linked_staging_starts_again(tmp_path: Path) -> None:
    with pytest.raises(AttachmentFetchError):
        await _fetch(tmp_path, _Source(refuse_at=CHUNK))
    (_staging(tmp_path) / f"{DIGEST}.json").write_text("{not json", encoding="utf-8")
    assert (await _fetch(tmp_path, _Source())).resumed_from == 0
    with pytest.raises(AttachmentFetchError):
        await _fetch(tmp_path, _Source(refuse_at=CHUNK), out=tmp_path / "second.bin")
    part = _staging(tmp_path) / f"{DIGEST}.part"
    part.unlink()
    part.symlink_to(tmp_path / "elsewhere")
    assert (await _fetch(tmp_path, _Source(), out=tmp_path / "second.bin")).resumed_from == 0
    assert not (tmp_path / "elsewhere").exists()


@pytest.mark.parametrize(
    "chunk",
    [
        {"offset": 1, "body": b"x", "eof": False},
        {"offset": 0, "body": BODY + b"x", "eof": True},
    ],
)
async def test_a_chunk_outside_the_announced_object_is_refused(
    tmp_path: Path, chunk: dict[str, Any]
) -> None:
    with pytest.raises(AttachmentFetchError, match="outside the announced object") as error:
        await _fetch(tmp_path, _Source(chunks=[chunk]))
    assert error.value.kind == "integrity"
    assert not (tmp_path / "object.bin").exists()


async def test_wrong_bytes_or_a_short_object_discard_the_staging(tmp_path: Path) -> None:
    forged = _Source(b"forged object bytes " * 5 + b"x")
    forged.length = len(forged.body)
    with pytest.raises(AttachmentFetchError, match="does not match") as error:
        await _fetch(tmp_path, forged, request=_request())
    assert error.value.kind == "integrity"
    assert list(_staging(tmp_path).iterdir()) == [_staging(tmp_path) / f"{DIGEST}.lock"]
    short = _Source(chunks=[{"offset": 0, "body": BODY[:10], "eof": True}])
    with pytest.raises(AttachmentFetchError, match=r"10 of 105 bytes"):
        await _fetch(tmp_path, short)
    assert not (tmp_path / "object.bin").exists()


async def test_an_existing_output_or_an_invalid_request_is_refused_before_any_read(
    tmp_path: Path,
) -> None:
    (tmp_path / "object.bin").write_bytes(b"keep")
    source = _Source()
    with pytest.raises(AttachmentFetchError, match="already exists") as error:
        await _fetch(tmp_path, source)
    assert error.value.kind == "local"
    for request in (_request(digest="ABC"), _request(scope="../escape")):
        with pytest.raises(AttachmentFetchError) as invalid:
            await _fetch(tmp_path, source, request=request, out=tmp_path / "new.bin")
        assert invalid.value.kind == "local"
    assert source.calls == []


async def test_discard_removes_only_an_existing_staging(tmp_path: Path) -> None:
    assert discard_staging(tmp_path / "state", _request()) is False
    with pytest.raises(AttachmentFetchError):
        await _fetch(tmp_path, _Source(refuse_at=CHUNK))
    assert discard_staging(tmp_path / "state", _request()) is True
    assert list(_staging(tmp_path).iterdir()) == [_staging(tmp_path) / f"{DIGEST}.lock"]


async def test_local_storage_failures_are_local_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "state").write_text("not a directory", encoding="utf-8")
    with pytest.raises(AttachmentFetchError, match="staging failed") as staging:
        await _fetch(tmp_path, _Source())
    assert staging.value.kind == "local"
    (tmp_path / "state").unlink()
    with pytest.raises(AttachmentFetchError, match="failed"):
        await _fetch(tmp_path, _Source(), out=tmp_path / "missing" / "object.bin")
    receipts = tmp_path / "state" / "attachments" / "receipts"
    receipts.write_text("not a directory", encoding="utf-8")
    with pytest.raises(AttachmentFetchError, match="receipt failed"):
        await _fetch(tmp_path, _Source(), out=tmp_path / "third.bin")


async def test_a_staging_write_or_removal_failure_is_a_local_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staging = _staging(tmp_path)

    class _LockingSource(_Source):
        """Make the staging directory unwritable just before the first chunk arrives."""

        async def __call__(
            self, action: str, *, scope: str, digest: str, offset: int | None
        ) -> dict[str, Any]:
            if action == "read":
                staging.chmod(0o500)
            return await super().__call__(action, scope=scope, digest=digest, offset=offset)

    try:
        with pytest.raises(AttachmentFetchError, match="staging write failed") as write:
            await _fetch(tmp_path, _LockingSource())
    finally:
        staging.chmod(0o700)
    assert write.value.kind == "local"
    with pytest.raises(AttachmentFetchError):
        await _fetch(tmp_path, _Source(refuse_at=CHUNK))

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise JournalIntegrityError("unlink refused")

    monkeypatch.setattr(attachment_fetch, "durable_unlink", refuse)
    with pytest.raises(AttachmentFetchError, match="removing attachment staging failed"):
        discard_staging(tmp_path / "state", _request())


async def test_the_importer_runs_before_the_output_and_its_refusal_keeps_the_staging(
    tmp_path: Path,
) -> None:
    seen: list[tuple[bytes, int, bool]] = []

    async def importer(part: Path, metadata: dict[str, Any]) -> dict[str, Any]:
        seen.append((part.read_bytes(), metadata["length"], (tmp_path / "object.bin").exists()))
        return {"state": "committed"}

    outcome = await _fetch(tmp_path, _Source(), importer=importer)
    assert seen == [(BODY, len(BODY), False)]
    assert outcome.local_commit == {"state": "committed"}
    receipt = json.loads(outcome.receipt_path.read_text(encoding="utf-8"))
    assert (receipt["schema"], receipt["local_commit"]) == (2, {"state": "committed"})

    async def refused(part: Path, metadata: dict[str, Any]) -> dict[str, Any]:
        raise AttachmentFetchError("the local hub refused the upload: denied", kind="import")

    with pytest.raises(AttachmentFetchError) as failure:
        await _fetch(tmp_path, _Source(), importer=refused, out=tmp_path / "second.bin")
    assert failure.value.kind == "import"
    assert not (tmp_path / "second.bin").exists()
    assert (_staging(tmp_path) / f"{DIGEST}.part").read_bytes() == BODY
    with pytest.raises(AttachmentFetchError, match="nothing to do") as idle:
        await _fetch(tmp_path, _Source(), out=None)
    assert idle.value.kind == "local"


async def test_two_transfers_in_the_same_second_keep_both_receipts(tmp_path: Path) -> None:
    first = await _fetch(tmp_path, _Source(), out=tmp_path / "one.bin")
    second = await _fetch(tmp_path, _Source(), out=tmp_path / "two.bin")
    assert first.receipt_path != second.receipt_path
    assert first.receipt_path.name.startswith(f"{DIGEST}-20270115T080000Z-")
    receipts = [
        json.loads(path.read_text(encoding="utf-8"))
        for path in (first.receipt_path, second.receipt_path)
    ]
    assert [receipt["output"] for receipt in receipts] == [
        str(tmp_path / "one.bin"),
        str(tmp_path / "two.bin"),
    ]


class _HeldSource(_Source):
    """Serves the first chunk, then holds the transfer until ``gate`` opens."""

    def __init__(self, gate: asyncio.Event) -> None:
        super().__init__()
        self.gate = gate
        self.holding = asyncio.Event()

    async def __call__(
        self, action: str, *, scope: str, digest: str, offset: int | None
    ) -> dict[str, Any]:
        if action == "read" and offset == CHUNK:
            self.holding.set()
            await self.gate.wait()
        return await super().__call__(action, scope=scope, digest=digest, offset=offset)


async def test_a_second_transfer_of_the_object_is_refused_while_the_first_holds_it(
    tmp_path: Path,
) -> None:
    gate = asyncio.Event()
    held = _HeldSource(gate)
    first = asyncio.create_task(_fetch(tmp_path, held, out=tmp_path / "first.bin"))
    await held.holding.wait()
    part = _staging(tmp_path) / f"{DIGEST}.part"
    assert part.read_bytes() == BODY[:CHUNK]
    other_source = FetchRequest(source_hub_id="hub-c", local_id="hub-b", scope=SCOPE, digest=DIGEST)
    wrong = _Source(b"W" * len(BODY))  # a second source that would overwrite the staging
    with pytest.raises(AttachmentFetchError, match="another transfer of this object") as busy:
        await _fetch(tmp_path, wrong, request=other_source, out=tmp_path / "second.bin")
    assert busy.value.kind == "local" and wrong.calls == [("info", None)]
    with pytest.raises(AttachmentFetchError, match="another transfer of this object"):
        discard_staging(tmp_path / "state", _request())
    assert part.read_bytes() == BODY[:CHUNK] and not (tmp_path / "second.bin").exists()
    gate.set()
    outcome = await first
    assert (tmp_path / "first.bin").read_bytes() == BODY
    assert json.loads(outcome.receipt_path.read_text(encoding="utf-8"))["source_hub_id"] == "hub-a"
    again = await _fetch(tmp_path, _Source(), request=other_source, out=tmp_path / "second.bin")
    assert (tmp_path / "second.bin").read_bytes() == BODY and again.resumed_from == 0
    assert list(_staging(tmp_path).iterdir()) == [_staging(tmp_path) / f"{DIGEST}.lock"]


async def test_a_lock_file_that_is_a_symbolic_link_is_refused(tmp_path: Path) -> None:
    staging = _staging(tmp_path)
    staging.mkdir(parents=True, mode=0o700)
    for directory in (tmp_path / "state", staging.parent.parent, staging.parent):
        directory.chmod(0o700)
    elsewhere = tmp_path / "elsewhere.lock"
    (staging / f"{DIGEST}.lock").symlink_to(elsewhere)
    with pytest.raises(AttachmentFetchError, match="attachment staging failed") as refused:
        await _fetch(tmp_path, _Source())
    assert refused.value.kind == "local" and not elsewhere.exists()
