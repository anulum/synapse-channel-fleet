# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — `synapse-fleet attachment fetch` against a real granting Core hub
"""The command fetches a granted object from a real source hub and maps each failure to an exit."""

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
from synapse_channel.core.acl import ATTACHMENT_READ, AclPolicy, AclRule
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
from licence_test_support import write_licence_material
from synapse_fleet import attachment_cli, cli
from trust_test_support import make_certificate, make_federation_store, write_trust_file

# The trust helpers are shared, untyped test fixtures; give them the types these tests use.
_make_certificate: Callable[..., Path] = make_certificate
_make_federation_store: Callable[..., Path] = make_federation_store
_write_trust_file: Callable[..., Path] = write_trust_file

RECIPIENT = "hub-recipient"
SOURCE = "hub-source"
SCOPE = "PROJECT"
TOKEN = "source-token"  # nosec B105
BODY = b"granted evidence bytes\x00" * 3000
DIGEST = hashlib.sha256(BODY).hexdigest()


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


def _private(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    path.chmod(0o600)
    return path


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
        pem = identity.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        key_file = _private(tmp_path / "recipient-identity.pem", pem)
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
    with pytest.raises(SystemExit):
        cli.main(_argv(config))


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
