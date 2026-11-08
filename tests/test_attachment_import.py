# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — committing a verified attachment into the local hub, step by step
"""The import reads its credentials safely, uploads in exact order and aborts what it began."""

from __future__ import annotations

import asyncio
import base64
import hashlib
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from synapse_channel.core.attachment_store import MAX_CHUNK_BYTES
from synapse_channel.core.protocol import MessageType

from synapse_fleet import attachment_import
from synapse_fleet.attachment_fetch import AttachmentFetchError, FetchRequest
from synapse_fleet.attachment_import import (
    ALREADY_EXISTS,
    MAX_LOCAL_LIFETIME_SECONDS,
    LocalCommit,
    commit_to_local_hub,
    import_provenance,
    read_local_hub_credentials,
)
from synapse_fleet.fleet_config import FleetConfigError, IdentityKeyConfig, LocalHubConfig

BODY = b"verified bytes " * 5000
DIGEST = hashlib.sha256(BODY).hexdigest()
REQUEST = FetchRequest(source_hub_id="hub-a", local_id="hub-b", scope="PROJECT", digest=DIGEST)
IDENTITY = "PROJECT/fleet-import"
NOW = 1_000_000.0


def _private(path: Path, data: bytes, mode: int = 0o600) -> Path:
    path.write_bytes(data)
    path.chmod(mode)
    return path


def _local(tmp_path: Path, key: bytes = b"local-key:local-secret", **extra: Any) -> LocalHubConfig:
    return LocalHubConfig(
        uri="ws://127.0.0.1:1",
        agent="fleet-import",
        message_auth_key_file=_private(tmp_path / "local.hmac", key),
        **extra,
    )


def test_credentials_are_read_once_and_never_rendered(tmp_path: Path) -> None:
    pem = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    local = _local(
        tmp_path,
        b"local-key:se:cret\n",
        token_file=_private(tmp_path / "local.token", b"local-token\n"),
        identity=IdentityKeyConfig(_private(tmp_path / "id.pem", pem), "local-identity"),
    )
    credentials = read_local_hub_credentials(local)
    assert (credentials.token, credentials.message_auth_key_id) == ("local-token", "local-key")
    assert credentials.message_auth_secret == b"se:cret"
    assert "se:cret" not in repr(credentials) and "local-token" not in repr(credentials)
    assert read_local_hub_credentials(_local(tmp_path)).token is None


@pytest.mark.parametrize(
    ("key", "mode", "match"),
    [
        (b"no-separator", 0o600, "one KEY_ID:SECRET line"),
        (b"local-key:", 0o600, "one KEY_ID:SECRET line"),
        (b" local-key:secret", 0o600, "one KEY_ID:SECRET line"),
        (b":secret", 0o600, "one KEY_ID:SECRET line"),
        (b"local-key:se\x01cret", 0o600, "without control characters"),
        (b"\xff\xfe", 0o600, "must contain UTF-8 text"),
        (b"local-key:secret", 0o644, "message_auth_key_file"),
    ],
)
def test_a_malformed_or_unsafe_key_file_is_refused_without_its_content(
    tmp_path: Path, key: bytes, mode: int, match: str
) -> None:
    local = _local(tmp_path)
    _private(local.message_auth_key_file, key, mode)
    with pytest.raises(FleetConfigError, match=match) as refused:
        read_local_hub_credentials(local)
    assert "secret" not in str(refused.value).replace("KEY_ID:SECRET", "")


def test_a_missing_file_or_an_unusable_identity_key_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = _local(tmp_path, token_file=tmp_path / "absent.token")
    with pytest.raises(FleetConfigError, match="local_hub token_file"):
        read_local_hub_credentials(missing)
    unusable = _local(
        tmp_path, identity=IdentityKeyConfig(_private(tmp_path / "id.pem", b"not pem"), "k")
    )
    with pytest.raises(FleetConfigError, match="identity key_file is unusable"):
        read_local_hub_credentials(unusable)

    def unreadable(*_args: object, **_kwargs: object) -> bytes:
        raise PermissionError("denied")

    monkeypatch.setattr(attachment_import, "read_owner_only_file_nofollow", unreadable)
    with pytest.raises(FleetConfigError, match="could not be read"):
        read_local_hub_credentials(_local(tmp_path))


class FakeHub:
    """Answer each signed request like Core's handler, with planted failures."""

    def __init__(self, *, fail: str = "", begin_error: str = "", abort_fails: bool = False):
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.received = 0
        self.fail = fail
        self.begin_error = begin_error
        self.abort_fails = abort_fails

    async def __call__(self, kind: str, **fields: Any) -> dict[str, Any]:
        self.calls.append((kind, fields))
        if kind == MessageType.ATTACHMENT_BEGIN:
            if self.begin_error:
                return {"operation": kind, "ok": False, "error": self.begin_error}
            return {"operation": kind, "ok": True, "upload_id": "u1"}
        if kind == MessageType.ATTACHMENT_CHUNK:
            if self.fail == "chunk":
                return {"operation": kind, "ok": False, "error": "invalid chunk offset"}
            self.received += len(base64.b64decode(fields["body"]))
            received = self.received + (1 if self.fail == "received" else 0)
            return {"operation": kind, "ok": True, "received": received}
        if kind == MessageType.ATTACHMENT_COMMIT:
            if self.fail == "commit":
                return {"operation": kind, "ok": False, "error": "attachment digest mismatch"}
            if self.fail == "no-metadata":
                return {"operation": kind, "ok": True}
            begin = self.calls[0][1]
            digest = "0" * 64 if self.fail == "metadata" else begin["digest"]
            return {
                "operation": kind,
                "ok": True,
                "metadata": {
                    "scope": begin["scope"],
                    "digest": digest,
                    "length": begin["length"],
                    "media_type": begin["media_type"],
                    "provenance": begin["provenance"],
                    "expires_at": begin["expires_at"],
                },
            }
        if self.abort_fails:
            raise AttachmentFetchError("connection lost", kind="import")
        return {"operation": kind, "ok": True}

    def kinds(self) -> list[str]:
        return [kind for kind, _ in self.calls]


def _staged(tmp_path: Path, body: bytes = BODY) -> Path:
    return _private(tmp_path / "object.part", body)


def _metadata(length: int = len(BODY), expires_at: float = NOW + 3600) -> dict[str, Any]:
    return {"length": length, "media_type": "application/pdf", "expires_at": expires_at}


async def _commit(tmp_path: Path, hub: FakeHub, **overrides: Any) -> LocalCommit:
    body = overrides.pop("body", BODY)
    metadata = overrides.pop("metadata", _metadata(len(body)))
    return await commit_to_local_hub(
        _staged(tmp_path, body),
        overrides.pop("request", REQUEST),
        metadata,
        identity=IDENTITY,
        upload=hub,
        clock=lambda: NOW,
    )


async def test_the_bytes_go_in_exact_chunks_and_the_commit_is_recorded(tmp_path: Path) -> None:
    hub = FakeHub()
    commit = await _commit(tmp_path, hub, metadata=_metadata(expires_at=NOW + 10**9))
    chunks = -(-len(BODY) // MAX_CHUNK_BYTES)
    assert hub.kinds() == ["attachment_begin", *["attachment_chunk"] * chunks, "attachment_commit"]
    offsets = [fields["offset"] for kind, fields in hub.calls if kind == "attachment_chunk"]
    assert offsets == list(range(0, len(BODY), MAX_CHUNK_BYTES))
    assert {fields["scope"] for _, fields in hub.calls} == {"PROJECT"}
    begin = hub.calls[0][1]
    assert begin["provenance"] == import_provenance("hub-a") == "fleet-transfer:hub-a"
    assert begin["expires_at"] == NOW + MAX_LOCAL_LIFETIME_SECONDS
    assert commit.to_json() == {
        "state": "committed",
        "identity": IDENTITY,
        "scope": "PROJECT",
        "digest": DIGEST,
        "length": len(BODY),
        "media_type": "application/pdf",
        "provenance": "fleet-transfer:hub-a",
        "expires_at": NOW + MAX_LOCAL_LIFETIME_SECONDS,
    }


async def test_an_empty_object_commits_without_chunks(tmp_path: Path) -> None:
    hub = FakeHub()
    empty = FetchRequest("hub-a", "hub-b", "PROJECT", hashlib.sha256(b"").hexdigest())
    commit = await _commit(tmp_path, hub, body=b"", request=empty)
    assert hub.kinds() == ["attachment_begin", "attachment_commit"]
    assert (commit.state, commit.length) == ("committed", 0)


async def test_an_object_the_store_holds_is_already_present(tmp_path: Path) -> None:
    hub = FakeHub(begin_error=ALREADY_EXISTS)
    commit = await _commit(tmp_path, hub)
    assert hub.kinds() == ["attachment_begin"]
    assert (commit.state, commit.media_type, commit.provenance) == ("already_present", None, None)


async def test_a_refused_begin_is_an_import_failure_without_an_abort(tmp_path: Path) -> None:
    hub = FakeHub(begin_error="attachment access denied")
    with pytest.raises(AttachmentFetchError, match="refused the upload: attachment access denied"):
        await _commit(tmp_path, hub)
    assert hub.kinds() == ["attachment_begin"]


@pytest.mark.parametrize(
    ("fail", "match"),
    [
        ("chunk", "refused the chunk at offset 0: invalid chunk offset"),
        ("received", "acknowledged a different length"),
        ("commit", "refused the commit: attachment digest mismatch"),
        ("no-metadata", "committed without metadata"),
    ],
)
async def test_a_failure_after_the_begin_aborts_the_upload(
    tmp_path: Path, fail: str, match: str
) -> None:
    hub = FakeHub(fail=fail)
    with pytest.raises(AttachmentFetchError, match=match) as refused:
        await _commit(tmp_path, hub)
    assert refused.value.kind == "import"
    assert hub.calls[-1] == ("attachment_abort", {"scope": "PROJECT", "upload_id": "u1"})


async def test_a_failed_abort_keeps_the_first_failure(tmp_path: Path) -> None:
    hub = FakeHub(fail="chunk", abort_fails=True)
    with pytest.raises(AttachmentFetchError, match="refused the chunk"):
        await _commit(tmp_path, hub)
    assert hub.kinds()[-1] == "attachment_abort"


async def test_committed_metadata_that_differs_is_refused(tmp_path: Path) -> None:
    hub = FakeHub(fail="metadata")
    with pytest.raises(AttachmentFetchError, match="differs from the object"):
        await _commit(tmp_path, hub)
    assert hub.kinds()[-1] == "attachment_commit"


async def test_results_are_matched_by_operation_and_an_error_frame_refuses() -> None:
    frames: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    frames.put_nowait({"type": "attachment_result", "operation": "attachment_begin", "ok": True})
    frames.put_nowait({"type": "attachment_result", "operation": "attachment_chunk", "ok": True})
    assert (await attachment_import._result_of(frames, "attachment_chunk"))["ok"] is True
    frames.put_nowait({"type": "error", "payload": "per-message authentication required"})
    refused = await attachment_import._result_of(frames, "attachment_commit")
    assert refused == {
        "operation": "attachment_commit",
        "ok": False,
        "error": "per-message authentication required",
    }
