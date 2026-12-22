# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — `synapse-fleet attachment fetch` against a real granting Core hub
"""The command fetches a granted object from a real source hub, commits it into a real local
hub on request, and maps each failure to an exit."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from synapse_channel.client.agent import SynapseAgent
from synapse_channel.core.acl import ATTACHMENT_READ, ATTACHMENT_WRITE, AclPolicy, AclRule
from synapse_channel.core.attachment_serving import AttachmentServingPolicy
from synapse_channel.core.attachment_store import MAX_CHUNK_BYTES, AttachmentStore
from synapse_channel.core.auth import TokenAuthenticator
from synapse_channel.core.federation import FederationBundle, FederationPeer, ScopeGrant
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.message_auth import (
    EventSignatureKey,
    EventSignatureTrustBundle,
    MessageAuthKey,
    MessageReplayCache,
)
from synapse_channel.core.message_auth_durable import DurableMessageAuthReplayStore
from synapse_channel.core.multihub_serving import MultiHubServingGrant, MultiHubServingPolicy
from synapse_channel.core.persistence import EventStore
from synapse_channel.core.role_grants import RoleGrants
from synapse_channel.core.tls import MTLSPeerTrustBundle

from claim_forward_test_support import running_hub
from hang_guard import HANG_GUARD_SECONDS
from licence_test_support import write_licence_material
from synapse_fleet import attachment_cli, cli
from synapse_fleet.attachment_fetch import FetchRequest
from synapse_fleet.attachment_import import local_hub_session, read_local_hub_credentials
from synapse_fleet.fleet_config import FleetConfigError, load_fleet_config
from trust_test_support import make_certificate, make_federation_store, write_trust_file

# The trust helpers are shared, untyped test fixtures; give them the types these tests use.
_make_certificate: Callable[..., Path] = make_certificate
_make_federation_store: Callable[..., Path] = make_federation_store
_write_trust_file: Callable[..., Path] = write_trust_file

RECIPIENT = "hub-recipient"
SOURCE = "hub-source"
SCOPE = "PROJECT"
TOKEN = "source-token"
BODY = b"granted evidence bytes\x00" * 3000
DIGEST = hashlib.sha256(BODY).hexdigest()
IMPORTER = f"{SCOPE}/fleet-import"
LOCAL_TOKEN = "local-token"
LOCAL_KEY = b"local-message-key"


@dataclass
class Source:
    """A fully governed source hub holding one object, and its owner's grant file."""

    hub: SynapseHub
    policy_path: Path
    identity: Ed25519PrivateKey

    def write_grants(self, grants: list[dict[str, object]]) -> None:
        """Replace the recipient grants atomically, as the source owner does."""
        replacement = self.policy_path.with_suffix(".new")
        replacement.write_text(json.dumps({"version": 1, "grants": grants}), encoding="utf-8")
        replacement.chmod(0o600)
        replacement.replace(self.policy_path)

    @staticmethod
    def grant() -> dict[str, object]:
        """Return the exact grant of the object to ``RECIPIENT``."""
        return {
            "recipient_hub": RECIPIENT,
            "scope": SCOPE,
            "digest": DIGEST,
            "expires_at": time.time() + 3600,
        }


@pytest.fixture
def source(tmp_path: Path) -> Iterator[Source]:
    identity = Ed25519PrivateKey.generate()
    senders = frozenset({RECIPIENT, "PROJECT/alice"})
    trust = EventSignatureTrustBundle(
        keys={
            "identity": EventSignatureKey.from_private_key(
                key_id="identity", private_key=identity, senders=senders
            )
        },
        replay_cache=MessageReplayCache(window_seconds=30, max_entries=512),
    )
    peer = FederationPeer(
        domain_id="recipient-domain",
        namespaces=frozenset({SCOPE}),
        signing_key_ids=frozenset({"peer-key"}),
        scope_grants=(ScopeGrant("read", SCOPE),),
    )
    serving = MultiHubServingPolicy(
        federation=FederationBundle([peer]),
        mtls=MTLSPeerTrustBundle(peers={}),
        grants={
            RECIPIENT: MultiHubServingGrant(
                "recipient-domain", SCOPE, "peer-key", identity_key_id="identity"
            )
        },
        clock=time.time,
    )
    store = AttachmentStore(tmp_path / "source-objects")
    upload = store.begin(
        scope=SCOPE,
        sender="PROJECT/alice",
        digest=DIGEST,
        length=len(BODY),
        media_type="application/octet-stream",
        provenance="claim:fleet-transfer-test",
        expires_at=time.time() + 3600,
    )
    for offset in range(0, len(BODY), MAX_CHUNK_BYTES):
        store.chunk(upload, "PROJECT/alice", offset, BODY[offset : offset + MAX_CHUNK_BYTES])
    store.commit(upload, "PROJECT/alice")
    policy_path = tmp_path / "recipients.json"
    policy_path.write_text('{"version":1,"grants":[]}', encoding="utf-8")
    policy_path.chmod(0o600)
    journal = EventStore(tmp_path / "source-events.db")
    replay = DurableMessageAuthReplayStore(
        tmp_path / "source-replay.db", max_entries=512, window_seconds=30
    )
    hub = SynapseHub(
        hub_id=SOURCE,
        attachment_store=store,
        journal=journal,
        attachment_serving_policy=AttachmentServingPolicy(policy_path),
        multihub_serving_policy=serving,
        authenticator=TokenAuthenticator({TOKEN: set(senders)}),
        identity_trust_bundle=trust,
        require_identity_binding=True,
        per_message_auth_keys={"hmac": MessageAuthKey("hmac", b"source-message-key", senders)},
        require_per_message_auth=True,
        per_message_auth_replay_store=replay,
        require_acl=True,
        acl_policy=AclPolicy([AclRule(ATTACHMENT_READ, "attachment", "*", namespace=SCOPE)]),
        role_grants=RoleGrants({f"{SCOPE}/{ATTACHMENT_READ}": frozenset({"PROJECT/alice"})}),
    )
    fixture = Source(hub, policy_path, identity)
    fixture.write_grants([Source.grant()])
    try:
        yield fixture
    finally:
        replay.close()
        journal.close()
        store.close()


@dataclass
class LocalHub:
    """This hub's own governed store; ``hub()`` serves it with or without the write grant."""

    store: AttachmentStore
    journal: EventStore
    replay: DurableMessageAuthReplayStore
    identity: Ed25519PrivateKey

    def hub(self, *, granted: bool) -> SynapseHub:
        """Return a hub over the store that lets ``IMPORTER`` write only when ``granted``."""
        trust = EventSignatureTrustBundle(
            keys={
                "local-identity": EventSignatureKey.from_private_key(
                    key_id="local-identity",
                    private_key=self.identity,
                    senders=frozenset({IMPORTER}),
                )
            },
            replay_cache=MessageReplayCache(window_seconds=30, max_entries=512),
        )
        grants = {f"{SCOPE}/{ATTACHMENT_WRITE}": frozenset({IMPORTER})} if granted else {}
        return SynapseHub(
            hub_id=RECIPIENT,
            attachment_store=self.store,
            journal=self.journal,
            authenticator=TokenAuthenticator({LOCAL_TOKEN: {IMPORTER}}),
            identity_trust_bundle=trust,
            require_identity_binding=True,
            per_message_auth_keys={
                "local-hmac": MessageAuthKey("local-hmac", LOCAL_KEY, frozenset({IMPORTER}))
            },
            require_per_message_auth=True,
            per_message_auth_replay_store=self.replay,
            require_acl=True,
            acl_policy=AclPolicy([AclRule(ATTACHMENT_WRITE, "attachment", "*", namespace=SCOPE)]),
            role_grants=RoleGrants(grants),
        )

    def read_back(self) -> bytes:
        """Return the committed object's bytes from the local store."""
        body, offset = b"", 0
        while True:
            chunk, eof = self.store.read(SCOPE, DIGEST, offset)
            body, offset = body + chunk, offset + len(chunk)
            if eof:
                return body


@pytest.fixture
def local(tmp_path: Path) -> Iterator[LocalHub]:
    store = AttachmentStore(tmp_path / "local-objects")
    journal = EventStore(tmp_path / "local-events.db")
    replay = DurableMessageAuthReplayStore(
        tmp_path / "local-replay.db", max_entries=512, window_seconds=30
    )
    try:
        yield LocalHub(store, journal, replay, Ed25519PrivateKey.generate())
    finally:
        replay.close()
        journal.close()
        store.close()


def _private(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    path.chmod(0o600)
    return path


def _pem(identity: Ed25519PrivateKey) -> bytes:
    return identity.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _with_local_hub(
    config: Path,
    uri: str,
    identity: Ed25519PrivateKey | None,
    *,
    key: bytes = b"local-hmac:" + LOCAL_KEY,
) -> Path:
    document = json.loads(config.read_text(encoding="utf-8"))
    local_hub: dict[str, Any] = {
        "uri": uri,
        "agent": "fleet-import",
        "token_file": str(_private(config.parent / "local.token", LOCAL_TOKEN.encode())),
        "message_auth_key_file": str(_private(config.parent / "local.hmac", key)),
    }
    if identity is not None:
        key_file = _private(config.parent / "local-identity.pem", _pem(identity))
        local_hub["identity"] = {"key_file": str(key_file), "key_id": "local-identity"}
    document["local_hub"] = local_hub
    config.write_text(json.dumps(document), encoding="utf-8")
    return config


def _config(tmp_path: Path, uri: str, *, identity: Ed25519PrivateKey | None = None) -> Path:
    licence = write_licence_material(tmp_path, hub_limit=2)
    peer: dict[str, Any] = {
        "id": SOURCE,
        "uri": uri,
        "interval": 1.0,
        "limit": 10,
        "token_file": str(_private(tmp_path / "source.token", TOKEN.encode())),
    }
    document: dict[str, Any] = {
        "version": 2,
        "local_id": RECIPIENT,
        "state_dir": str(tmp_path / "state"),
        "licence_file": str(licence.licence_path),
        "licence_trust_store": str(licence.trust_path),
        "scheduler": {
            "max_concurrency": 1,
            "max_pages": 1,
            "max_events": 1,
            "max_peer_seconds": 1.0,
        },
        "peers": [peer],
    }
    if identity is not None:
        key_file = _private(tmp_path / "recipient-identity.pem", _pem(identity))
        document["identity"] = {"key_file": str(key_file), "key_id": "identity"}
    path = tmp_path / "fleet.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _argv(config: Path, *extra: str) -> list[str]:
    return [
        "attachment",
        "fetch",
        "--config",
        str(config),
        "--peer",
        SOURCE,
        "--scope",
        SCOPE,
        "--digest",
        DIGEST,
        *extra,
    ]


async def test_a_granted_object_is_fetched_whole_and_a_revoked_one_is_refused(
    source: Source, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "evidence.bin"
    async with running_hub(source.hub) as uri:
        config = _config(tmp_path, uri, identity=source.identity)
        code = await asyncio.to_thread(cli.main, _argv(config, "--out", str(out), "--json"))
        fetched = capsys.readouterr()
        source.write_grants([])
        refused = await asyncio.to_thread(
            cli.main, _argv(config, "--out", str(tmp_path / "again.bin"))
        )
        refusal = capsys.readouterr()
    assert code == attachment_cli.EXIT_FETCHED
    document = json.loads(fetched.out)
    assert (document["length"], document["source_hub_id"]) == (len(BODY), SOURCE)
    assert document["chunks"] == -(-len(BODY) // MAX_CHUNK_BYTES)
    assert out.read_bytes() == BODY
    receipt = json.loads(Path(document["receipt"]).read_text(encoding="utf-8"))
    assert (receipt["recipient_hub_id"], receipt["verified"]) == (RECIPIENT, True)
    assert TOKEN not in fetched.out + fetched.err + json.dumps(receipt)
    assert refused == attachment_cli.EXIT_SOURCE
    assert "attachment unavailable" in refusal.err
    assert not (tmp_path / "again.bin").exists()


def _fake_source(body: bytes) -> Callable[..., Awaitable[dict[str, Any]]]:
    async def fake(action: str, **fields: Any) -> dict[str, Any]:
        if action == "info":
            return {
                "scope": SCOPE,
                "digest": DIGEST,
                "length": len(body),
                "media_type": "application/octet-stream",
                "provenance": "claim:test",
                "expires_at": time.time() + 60,
            }
        offset = fields["offset"]
        return {"offset": offset, "body": body[offset:], "eof": True}

    return fake


def test_text_output_discard_and_the_token_passed_per_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: list[dict[str, Any]] = []
    serve = _fake_source(BODY)

    async def record(action: str, **fields: Any) -> dict[str, Any]:
        seen.append(fields)
        return await serve(action, **fields)

    monkeypatch.setattr(attachment_cli, "request_attachment", record)
    config = _config(tmp_path, "ws://127.0.0.1:1")
    assert cli.main(_argv(config, "--out", str(tmp_path / "a.bin"))) == 0
    assert capsys.readouterr().out.startswith(f"fetched {DIGEST} ({len(BODY)} bytes, 1 chunks")
    assert {fields["token"] for fields in seen} == {TOKEN}
    assert {fields["local_id"] for fields in seen} == {RECIPIENT}
    assert {fields["signer"] for fields in seen} == {None}
    assert cli.main(_argv(config, "--discard")) == 0
    assert capsys.readouterr().out.strip() == f"staging for {DIGEST}: nothing staged"
    assert cli.main(_argv(config, "--discard", "--json")) == 0
    assert json.loads(capsys.readouterr().out) == {"digest": DIGEST, "discarded": False}


def test_wrong_bytes_exit_three_and_bad_input_exits_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(attachment_cli, "request_attachment", _fake_source(b"x" * len(BODY)))
    config = _config(tmp_path, "ws://127.0.0.1:1")
    assert cli.main(_argv(config, "--out", str(tmp_path / "a.bin"))) == 3
    assert "does not match" in capsys.readouterr().err
    assert cli.main(_argv(config, "--out", str(tmp_path / "b.bin"), "--timeout", "0")) == 2
    assert cli.main(_argv(config, "--out", str(tmp_path / "c.bin"), "--timeout", "nan")) == 2
    wrong_peer = _argv(config, "--out", str(tmp_path / "d.bin"))
    wrong_peer[wrong_peer.index(SOURCE)] = "nobody"
    assert cli.main(wrong_peer) == 2
    assert "no peer 'nobody'" in capsys.readouterr().err
    assert cli.main(_argv(config)) == 2
    assert "one of --out, --import or --discard" in capsys.readouterr().err
    assert cli.main(_argv(config, "--discard", "--import")) == 2
    assert "--discard cannot be combined with --import" in capsys.readouterr().err
    assert cli.main(_argv(config, "--import")) == 2
    assert "needs a local_hub section" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        cli.main(_argv(config, "--out", "x.bin", "--discard"))


def test_a_configured_peer_trust_builds_a_verifying_context(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_path = _config(tmp_path, "ws://source.example:8876")
    certificate = _make_certificate(tmp_path)
    private_key = certificate.with_suffix(".key")
    certificate.chmod(0o600)
    private_key.chmod(0o600)
    store = _make_federation_store(tmp_path, certificate)
    trust = _write_trust_file(tmp_path, certificate, peer_id=SOURCE)
    config = json.loads(config_path.read_text(encoding="utf-8"))
    config["peers"][0]["trust"] = {"config": str(trust), "federation_store": str(store)}
    config["peers"][0]["client_certificate_file"] = str(certificate)
    config["peers"][0]["client_key_file"] = str(private_key)
    config_path.write_text(json.dumps(config), encoding="utf-8")
    assert cli.main(_argv(config_path, "--out", str(tmp_path / "a.bin"))) == 1
    assert "requires TLS outside loopback" in capsys.readouterr().err


async def test_import_commits_the_object_and_a_rerun_finds_it_present(
    source: Source, local: LocalHub, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "copy.bin"
    async with running_hub(source.hub) as source_uri, running_hub(local.hub(granted=True)) as uri:
        config = _config(tmp_path, source_uri, identity=source.identity)
        _with_local_hub(config, uri, local.identity)
        first = await asyncio.to_thread(cli.main, _argv(config, "--import", "--json"))
        imported = capsys.readouterr()
        second = await asyncio.to_thread(cli.main, _argv(config, "--import", "--out", str(out)))
        again = capsys.readouterr()
        third = await asyncio.to_thread(cli.main, _argv(config, "--import"))
        only_import = capsys.readouterr().out
    assert first == second == third == attachment_cli.EXIT_FETCHED
    assert f"chunks, resumed from 0) into the local hub as {IMPORTER} (already_present);" in (
        only_import
    )
    document = json.loads(imported.out)
    commit = document["local_commit"]
    assert (document["output"], commit["state"], commit["identity"]) == (
        None,
        "committed",
        IMPORTER,
    )
    assert local.store.info(SCOPE, DIGEST)["provenance"] == f"fleet-transfer:{SOURCE}"
    assert local.read_back() == BODY
    receipt = json.loads(Path(document["receipt"]).read_text(encoding="utf-8"))
    assert (receipt["schema"], receipt["output"], receipt["local_commit"]) == (2, None, commit)
    assert f"and into the local hub as {IMPORTER} (already_present)" in again.out
    assert out.read_bytes() == BODY
    seen = imported.out + imported.err + again.out + again.err + json.dumps(receipt)
    assert all(secret not in seen for secret in (TOKEN, LOCAL_TOKEN, LOCAL_KEY.decode()))


async def test_a_refused_import_keeps_the_verified_staging_for_a_rerun(
    source: Source, local: LocalHub, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "copy.bin"
    staged = tmp_path / "state" / "attachments" / "staging" / SCOPE / f"{DIGEST}.part"
    async with running_hub(source.hub) as source_uri:
        config = _config(tmp_path, source_uri, identity=source.identity)
        async with running_hub(local.hub(granted=False)) as uri:
            _with_local_hub(config, uri, local.identity)
            refused = await asyncio.to_thread(
                cli.main, _argv(config, "--import", "--out", str(out))
            )
        refusal = capsys.readouterr()
        assert refused == attachment_cli.EXIT_IMPORT
        assert "refused the upload: attachment access denied" in refusal.err
        assert staged.stat().st_size == len(BODY)
        assert not out.exists()
        async with running_hub(local.hub(granted=True)) as uri:
            _with_local_hub(config, uri, local.identity)
            code = await asyncio.to_thread(
                cli.main, _argv(config, "--import", "--out", str(out), "--json")
            )
        document = json.loads(capsys.readouterr().out)
    assert code == attachment_cli.EXIT_FETCHED
    assert (document["resumed_from"], document["local_commit"]["state"]) == (len(BODY), "committed")
    assert out.read_bytes() == local.read_back() == BODY
    assert not staged.exists()


def test_an_unreachable_local_hub_exits_four_and_keeps_the_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(attachment_cli, "request_attachment", _fake_source(BODY))
    config = _with_local_hub(_config(tmp_path, "ws://127.0.0.1:1"), "ws://127.0.0.1:1", None)
    assert cli.main(_argv(config, "--import", "--timeout", "2")) == attachment_cli.EXIT_IMPORT
    assert f"the local hub did not accept {IMPORTER}" in capsys.readouterr().err
    assert (tmp_path / "state" / "attachments" / "staging" / SCOPE / f"{DIGEST}.part").exists()


async def test_a_wrong_message_key_send_failure_or_silent_hub_is_an_import_failure(
    local: LocalHub,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(attachment_cli, "request_attachment", _fake_source(BODY))
    real_send = SynapseAgent.send_attachment

    async def refuse(self: SynapseAgent, msg_type: str, **fields: Any) -> None:
        raise ValueError("hub does not advertise attachment protocol version four")

    async def silent(self: SynapseAgent, msg_type: str, **fields: Any) -> None:
        return None

    async with running_hub(local.hub(granted=True)) as uri:
        config = _config(tmp_path, "ws://127.0.0.1:1")
        _with_local_hub(config, uri, local.identity, key=b"local-hmac:not-the-key")
        wrong_key = await asyncio.to_thread(cli.main, _argv(config, "--import"))
        wrong_key_err = capsys.readouterr().err
        _with_local_hub(config, uri, local.identity)
        monkeypatch.setattr(SynapseAgent, "send_attachment", refuse)
        send_failed = await asyncio.to_thread(cli.main, _argv(config, "--import"))
        send_failed_err = capsys.readouterr().err
        monkeypatch.setattr(SynapseAgent, "send_attachment", silent)
        no_result = await asyncio.to_thread(cli.main, _argv(config, "--import", "--timeout", "1"))
        no_result_err = capsys.readouterr().err
        monkeypatch.setattr(SynapseAgent, "send_attachment", real_send)
    assert wrong_key == send_failed == no_result == attachment_cli.EXIT_IMPORT
    assert "the local hub refused the upload" in wrong_key_err
    assert "cannot take the attachment: hub does not advertise" in send_failed_err
    assert "sent no result for attachment_begin" in no_result_err
    assert "not-the-key" not in wrong_key_err


def test_a_plaintext_local_hub_off_loopback_is_refused_before_anything_is_sent(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    remote = "ws://hub.example:8876"
    config = _with_local_hub(_config(tmp_path, "ws://127.0.0.1:1"), remote, None)
    assert cli.main(_argv(config, "--import")) == attachment_cli.EXIT_LOCAL
    error = capsys.readouterr().err
    assert "local_hub uri must use wss:// outside loopback" in error
    assert LOCAL_TOKEN not in error
    assert not (tmp_path / "state" / "attachments").exists()


async def test_the_import_helpers_refuse_a_plaintext_remote_hub_built_in_code(
    tmp_path: Path,
) -> None:
    import dataclasses

    path = _with_local_hub(_config(tmp_path, "ws://127.0.0.1:1"), "ws://127.0.0.1:1", None)
    loaded = load_fleet_config(path)
    assert loaded.local_hub is not None
    remote = dataclasses.replace(loaded.local_hub, uri="ws://hub.example:8876")
    request = FetchRequest(source_hub_id=SOURCE, local_id=RECIPIENT, scope=SCOPE, digest=DIGEST)
    with pytest.raises(FleetConfigError, match="must use wss:// outside loopback"):
        attachment_cli.local_importer(
            dataclasses.replace(loaded, local_hub=remote), request, timeout=1.0
        )
    credentials = read_local_hub_credentials(loaded.local_hub)
    session = local_hub_session(remote, credentials, IMPORTER, timeout=HANG_GUARD_SECONDS)
    with pytest.raises(FleetConfigError, match="must use wss:// outside loopback"):
        await session.__aenter__()  # refused before any connection is opened
