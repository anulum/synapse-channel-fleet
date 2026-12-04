# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — current Core delivery and older peer compatibility
"""Exercise the delivery, audit and wire guarantees shown to Fleet operators."""

from __future__ import annotations

import json
from contextlib import closing
from http import HTTPStatus
from pathlib import Path

import pytest
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_wire import LogSnapshot, encode_log_snapshot
from synapse_channel.core.persistence import EventStore
from synapse_channel.core.protocol import WIRE_PROTOCOL_VERSION, MessageType, build_envelope
from synapse_channel.core.receipt_signing import generate_receipt_signing_key
from websockets.asyncio.server import ServerConnection, serve
from websockets.http11 import Request, Response

from claim_forward_test_support import running_hub
from multihub_serving_test_support import injected_serving_policy, write_multihub_test_material
from synapse_fleet import cli
from synapse_fleet.doctor import diagnose
from synapse_fleet.forward_backlog import forward_backlog_prober
from synapse_fleet.journal_audit_receipt import verify_audit_equality
from synapse_fleet.journal_checkpoint_ops import persist_checkpoint, verify_checkpoint
from synapse_fleet.observed_view import build_observed_view_from_journal
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.peer_transport_selection import default_fetcher_factory
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon
from synapse_fleet.sync_status import write_status

DOCS = Path(__file__).resolve().parents[1] / "docs"
PEER = "origin"
LOCAL = "observer"
RECEIPTS = (
    EventKind.DELIVERY_RECEIPT_REQUESTED,
    EventKind.DELIVERY_RECEIPT_IMMEDIATE,
    EventKind.DELIVERY_RECEIPT_DEFERRED,
    EventKind.DELIVERY_RECEIPT_EXPIRED,
)
WITHHELD = (
    EventKind.DELIVERY_INTENT_ACCEPTED,
    EventKind.DELIVERY_INTENT_QUEUED,
    EventKind.DELIVERY_INTENT_TRANSITION,
    EventKind.DEAD_LETTER_FORWARDING,
)


def test_wire_guide_matches_the_installed_negotiation() -> None:
    """Check that both examples display the negotiation returned by Core."""
    wire = (DOCS / "wire-compatibility.md").read_text(encoding="utf-8")
    example = json.loads(wire.partition("```json\n")[2].partition("\n```")[0])
    negotiation = example["wire_compatibility"]
    assert negotiation["local_version"] == WIRE_PROTOCOL_VERSION
    assert negotiation["peer_version"] == negotiation["effective_version"] == 2
    assert negotiation["warning"] == (
        f"peer wire protocol version 2 is older than local version {WIRE_PROTOCOL_VERSION}; "
        "using compatibility version 2"
    )
    assert negotiation["warning"] in wire.split("```text", 1)[1]
    assert f"wire=local:{WIRE_PROTOCOL_VERSION}/peer:2/effective:2" in wire


def test_delivery_guide_describes_only_the_public_receipt_fields() -> None:
    """Keep delivery-source authority and withheld rows visible in the capability table."""
    core = (DOCS / "core-compatibility.md").read_text(encoding="utf-8").splitlines()
    delivery = next(line for line in core if line.startswith("| `session-bound-delivery`"))
    for term in (
        "public-v3",
        "dead_lettered",
        "message_seq",
        "delivered",
        "_withheld",
        "acknowledge",
    ):
        assert term in delivery


def test_forwarding_guide_identifies_the_backlog_and_grant_owners() -> None:
    """Direct operators to the component that can answer each forwarding question."""
    core = (DOCS / "core-compatibility.md").read_text(encoding="utf-8").splitlines()
    forwarding = next(line for line in core if line.startswith("| `cross-hub-message-forwarding`"))
    for term in ("forward-backlog-view", "doctor", "grants", "synapse federation"):
        assert term in forwarding


def seed_delivery_log(store: EventStore) -> dict[str, dict[str, object]]:
    """Return the expected public fields independently of Core's projection."""
    expected: dict[str, dict[str, object]] = {}
    for index, kind in enumerate(RECEIPTS, start=1):
        public: dict[str, object] = {"delivered": index % 2 == 0, "message_seq": index}
        if kind == EventKind.DELIVERY_RECEIPT_IMMEDIATE:
            # View public-v3 serves the dead-letter flag of an immediate receipt only.
            public["dead_lettered"] = True
        store.append(kind, {**public, "target": "local/recipient", "dead_lettered": True})
        expected[kind] = public
    for kind in WITHHELD:
        store.append(kind, {"intent_id": "only-at-source", "target": "local/recipient"})
        expected[kind] = {"_withheld": "public-v3"}
    advert: dict[str, object] = {
        "hub_id": PEER,
        "advertiser": "build-team",
        "advert": {"capacity": 2},
    }
    store.append(EventKind.ENTITLEMENT_ADVERT, {**advert, "private_note": "only-at-source"})
    expected[EventKind.ENTITLEMENT_ADVERT] = advert
    return expected


def check_signed_prefix(root: Path, count: int, capsys: pytest.CaptureFixture[str]) -> None:
    """Compare independently signed CLI receipts for the same pre-connection prefix."""
    source_key = root / "source.key"
    mirror_key = root / "mirror.key"
    generate_receipt_signing_key(source_key)
    generate_receipt_signing_key(mirror_key)
    source = root / "source.json"
    mirror = root / "mirror.json"
    assert (
        cli.main(
            [
                "journal",
                "source-merkle",
                "--db",
                str(root / "peer.db"),
                "--source-id",
                PEER,
                "--through",
                str(count),
                "--signing-key",
                str(source_key),
                "--json",
            ]
        )
        == 0
    )
    source.write_text(capsys.readouterr().out, encoding="utf-8")
    assert (
        cli.main(
            [
                "journal",
                "merkle",
                "--state-dir",
                str(root / "state"),
                "--peer",
                PEER,
                "--source-receipt",
                str(source),
                "--source-key",
                f"{source_key}.pub",
                "--signing-key",
                str(mirror_key),
                "--json",
            ]
        )
        == 0
    )
    mirror.write_text(capsys.readouterr().out, encoding="utf-8")
    for path in (source, mirror):
        receipt = json.loads(path.read_text(encoding="utf-8"))
        assert receipt["schema_version"] == 2
        assert receipt["verification"]["merkle"]["view"] == "public-v3"
    equality = verify_audit_equality(
        source_receipt_path=source,
        mirror_receipt_path=mirror,
        source_key_path=f"{source_key}.pub",
        mirror_key_path=f"{mirror_key}.pub",
    )
    assert equality.tree_size == count
    assert equality.view == "public-v3"


async def test_served_delivery_prefix_is_advisory_and_auditable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Drain a real current hub, checkpoint its public mirror and verify both signatures."""
    state = tmp_path / "state"
    journal = PeerJournal(state)
    material = write_multihub_test_material(tmp_path, hub_id=PEER, senders=(LOCAL,))
    with closing(EventStore(tmp_path / "peer.db")) as store:
        expected = seed_delivery_log(store)
        original = store.read_since(0)
        hub = SynapseHub(
            hub_id=PEER,
            journal=store,
            enable_metrics=True,
            multihub_serving_policy=injected_serving_policy(material),
        )
        async with running_hub(hub) as uri:
            link = PeerLink(peer_id=PEER, uri=uri)
            factory = default_fetcher_factory(LOCAL)
            daemon = SyncDaemon(
                local_id=LOCAL, links=[link], journal=journal, fetcher_factory=factory
            )
            status = await daemon.run_cycle()
            assert status.peers[0].last_error is None
            rows = journal.read_events(PEER)[: len(expected)]
            assert [row.seq for row in rows] == list(range(1, len(expected) + 1))
            assert {row.kind: row.payload for row in rows} == expected
            checkpoint = persist_checkpoint(journal)
            assert verify_checkpoint(journal) == checkpoint
            assert checkpoint.peers[PEER].cursor >= len(expected)
            observed = await build_observed_view_from_journal(journal, status.to_dict())
            assert not observed.tasks
            assert "never grant claims or local authority" in str(observed.to_dict()["advisory"])
            assert {
                row.kind: row.payload for row in store.read_since(0)[: len(expected)]
            } != expected
            write_status(state, status)
            report = await diagnose(
                local_id=LOCAL,
                links=[link],
                state_dir=state,
                fetcher_factory=factory,
                backlog_probers={
                    PEER: forward_backlog_prober(uri, token_source=None, ssl_context=None)
                },
            )
            assert report.peers[0].reachable
            assert report.peers[0].forward_backlog_state == "reported"
        after = store.read_since(0)
        assert after[: len(original)] == original
        assert all(
            row.kind not in {*RECEIPTS, *WITHHELD, EventKind.CLAIM, EventKind.OPERATION_DECLARED}
            for row in after[len(original) :]
        )
    check_signed_prefix(tmp_path, len(expected), capsys)


@pytest.mark.parametrize("version", [2, 5])
async def test_older_advertisement_reaches_status_and_doctor(
    tmp_path: Path, version: int, capsys: pytest.CaptureFixture[str]
) -> None:
    """Negotiate over a loopback peer serving the historical welcome and health formats."""

    def health(connection: ServerConnection, request: Request) -> Response | None:
        """Serve the legacy health document at the same address as the replication endpoint."""
        if request.path == "/health":
            return connection.respond(HTTPStatus.OK, json.dumps({"status": "ok", "hub_id": PEER}))
        return None

    async def send_page(connection: ServerConnection) -> None:
        """Advertise the peer wire version and return a complete empty journal page."""
        request = json.loads(await connection.recv())
        welcome = build_envelope(PEER, MessageType.WELCOME, target=LOCAL, protocol_version=version)
        await connection.send(json.dumps(welcome))
        page = encode_log_snapshot(
            LogSnapshot(events=(), next_cursor=request["after_seq"], log_end_seq=0)
        )
        await connection.send(
            json.dumps(
                build_envelope(PEER, MessageType.MULTIHUB_LOG_SNAPSHOT, target=LOCAL, **page)
            )
        )

    async with serve(send_page, "127.0.0.1", 0, process_request=health) as server:
        uri = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        link = PeerLink(peer_id=PEER, uri=uri)
        factory = default_fetcher_factory(LOCAL)
        daemon = SyncDaemon(
            local_id=LOCAL, links=[link], journal=PeerJournal(tmp_path), fetcher_factory=factory
        )
        status = await daemon.run_cycle()
        assert status.peers[0].last_error is None
        write_status(tmp_path, status)
        assert cli.main(["sync", "status", "--state-dir", str(tmp_path), "--json"]) == 0
        wire = json.loads(capsys.readouterr().out)["peers"][0]["wire_compatibility"]
        assert (wire["local_version"], wire["peer_version"], wire["effective_version"]) == (
            7,
            version,
            version,
        )
        assert (
            wire["warning"]
            == f"peer wire protocol version {version} is older than local version 7; "
            f"using compatibility version {version}"
        )
        report = await diagnose(
            local_id=LOCAL,
            links=[link],
            state_dir=tmp_path,
            fetcher_factory=factory,
            backlog_probers={
                PEER: forward_backlog_prober(uri, token_source=None, ssl_context=None)
            },
        )
        peer = report.peers[0]
        assert peer.reachable
        assert peer.wire_compatibility is not None
        assert (
            peer.wire_compatibility.peer_version
            == peer.wire_compatibility.effective_version
            == version
        )
        assert f"wire compatibility: {wire['warning']}" in peer.warnings
        assert peer.forward_backlog_state == "not-reported"
