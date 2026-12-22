# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for binding each mirrored peer to its journal instance
"""The binding rule, the first durable bind, replaced peers, and every production fetcher."""

from __future__ import annotations

import ast
import asyncio
import inspect
import json
import socket
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_follower import store_fetcher
from synapse_channel.core.multihub_transport import network_fetcher
from synapse_channel.core.persistence import EventStore, StoredEvent
from synapse_channel.federation_api.models import (
    JournalInstance,
)

from hang_guard import HANG_GUARD_SECONDS
from journal_test_support import manifest_path
from multihub_serving_test_support import injected_serving_policy, write_multihub_test_material
from synapse_fleet import live_trust_fetcher
from synapse_fleet.journal_checkpoint_ops import verify_checkpoint
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_instance_binding import bound_journal_instance, checked_journal_instance
from synapse_fleet.journal_manifest import SegmentManifest
from synapse_fleet.journal_manifest_codec import encode_manifest_envelope
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.live_token_fetcher import LiveTokenFetcher
from synapse_fleet.live_trust_fetcher import LiveTrustFetcher
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.peer_transport_selection import default_fetcher_factory
from synapse_fleet.sync_daemon import BackoffPolicy, PeerLink, SyncDaemon
from trust_test_support import make_live_trust

FIRST = JournalInstance(instance="1" * 32, floor=0)
SECOND = JournalInstance(instance="2" * 32, floor=0)


def _event(seq: int) -> StoredEvent:
    return StoredEvent(seq=seq, ts=1000.0 + seq, kind="task_update", payload={"n": seq})


@pytest.mark.parametrize(
    ("bound", "observed", "expected"),
    [(None, None, None), (None, FIRST, FIRST), (FIRST, FIRST, FIRST)],
)
def test_binding_rule_allows_staying_unbound_one_bind_and_no_change(
    bound: JournalInstance | None,
    observed: JournalInstance | None,
    expected: JournalInstance | None,
) -> None:
    """Unbound may stay unbound or bind once; a bound peer may only repeat its instance."""
    assert bound_journal_instance(bound, observed, peer_id="hub-b") == expected


@pytest.mark.parametrize(
    ("observed", "match"),
    [
        (SECOND, f"changed from {FIRST.instance} \\(floor 0\\) to {SECOND.instance}"),
        (None, f"stopped reporting its bound journal instance {FIRST.instance}"),
    ],
)
def test_binding_rule_refuses_a_changed_or_withdrawn_instance(
    observed: JournalInstance | None, match: str
) -> None:
    """A bound peer that reports another instance, or none, is refused."""
    with pytest.raises(JournalIntegrityError, match=match):
        bound_journal_instance(FIRST, observed, peer_id="hub-b")


def test_manifest_bind_returns_itself_unless_it_binds() -> None:
    """The pure helper keeps the same manifest when nothing changes."""
    unbound = SegmentManifest(peer_id="hub-b")
    assert unbound.bind_journal_instance(None) is unbound
    bound = unbound.bind_journal_instance(FIRST)
    assert bound.journal_instance == FIRST
    assert bound.bind_journal_instance(FIRST) is bound


def test_first_reported_instance_binds_an_empty_manifest_before_any_event(tmp_path: Path) -> None:
    """An empty first page still pins the peer, in a manifest with no segment."""
    state = tmp_path / "state"
    journal = PeerJournal(state)

    tail = journal.append_events("hub-b", [], journal_instance=FIRST, verify_journal_instance=True)

    assert tail == 0

    document = json.loads(manifest_path(state, "hub-b").read_text())["manifest"]
    assert document["version"] == 2
    assert document["segments"] == []
    assert document["journal_instance"] == {"instance": FIRST.instance, "floor": 0}
    assert journal.segment_state("hub-b").manifest.journal_instance == FIRST
    assert journal.cursor("hub-b") == 0
    assert verify_checkpoint(journal) is None


def test_an_upgraded_mirror_binds_into_its_existing_version_one_manifest(tmp_path: Path) -> None:
    """A 0.12.0 mirror with sealed segments gains its binding and keeps its whole chain."""
    state = tmp_path / "state"
    journal = PeerJournal(state, policy=JournalPolicy(segment_max_bytes=1, segment_max_events=1))
    journal.append_events("hub-b", [_event(1)])
    journal.append_events("hub-b", [_event(2)])
    sealed = journal.segment_state("hub-b").manifest
    assert len(sealed.segments) == 2
    legacy = sealed.to_dict()
    legacy["version"] = 1
    del legacy["min_reader_version"]
    del legacy["journal_instance"]
    path = manifest_path(state, "hub-b")
    path.write_bytes(encode_manifest_envelope(legacy))
    path.chmod(0o600)

    journal.append_events("hub-b", [], journal_instance=FIRST, verify_journal_instance=True)

    rebound = journal.segment_state("hub-b").manifest
    assert rebound.journal_instance == FIRST
    assert rebound.segments == sealed.segments
    assert json.loads(path.read_text())["manifest"]["version"] == 2
    assert [event.seq for event in journal.read_events("hub-b")] == [1, 2]
    assert verify_checkpoint(journal) is None


def test_unbound_peer_stays_without_a_manifest(tmp_path: Path) -> None:
    """A peer whose Core reports no instance leaves no binding behind."""
    state = tmp_path / "state"
    journal = PeerJournal(state)
    tail = journal.append_events(
        "hub-b", [_event(1)], journal_instance=None, verify_journal_instance=True
    )
    assert tail == 1
    assert not manifest_path(state, "hub-b").exists()
    assert journal.segment_state("hub-b").manifest.journal_instance is None


def test_a_changed_or_withdrawn_instance_appends_nothing(tmp_path: Path) -> None:
    """The refusal comes before any byte of the page is written."""
    journal = PeerJournal(tmp_path / "state")
    journal.append_events(
        "hub-b", [_event(1), _event(2)], journal_instance=FIRST, verify_journal_instance=True
    )
    for observed, match in ((SECOND, "changed from"), (None, "stopped reporting")):
        with pytest.raises(JournalIntegrityError, match=match):
            journal.append_events(
                "hub-b", [_event(3)], journal_instance=observed, verify_journal_instance=True
            )
        assert journal.cursor("hub-b") == 2
        assert [event.seq for event in journal.read_events("hub-b")] == [1, 2]
    assert journal.segment_state("hub-b").manifest.journal_instance == FIRST


def test_a_floor_above_the_mirrored_tail_is_accepted(tmp_path: Path) -> None:
    """An upgraded hub stamps its floor at its highest sequence, above a lagging mirror."""
    journal = PeerJournal(tmp_path / "state")
    upgraded = JournalInstance(instance="3" * 32, floor=1_000_000)
    assert (
        journal.append_events(
            "hub-b", [_event(1)], journal_instance=upgraded, verify_journal_instance=True
        )
        == 1
    )
    assert journal.segment_state("hub-b").manifest.journal_instance == upgraded


class _PeerAddress:
    """One link's fetcher whose hub can be replaced under the same address."""

    def __init__(self, store: EventStore, limit: int) -> None:
        self.limit = limit
        self.serve(store)

    def serve(self, store: EventStore) -> None:
        self._fetch = store_fetcher(store)

    @property
    def last_journal_instance(self) -> JournalInstance | None:
        return checked_journal_instance(
            getattr(self._fetch, "last_journal_instance", None), "store"
        )

    async def __call__(self, after_seq: int) -> list[StoredEvent]:
        return list(await self._fetch(after_seq))[: self.limit]


class _Clock:
    def __init__(self) -> None:
        self.now = 10_000.0

    def __call__(self) -> float:
        return self.now


def _store(path: Path, count: int) -> EventStore:
    store = EventStore(path)
    for index in range(count):
        store.append("task_update", {"n": index + 1})
    return store


def _two_peer_daemon(
    state: Path, addresses: dict[str, _PeerAddress], clock: Callable[[], float]
) -> SyncDaemon:
    return SyncDaemon(
        local_id="fleet-a",
        links=[
            PeerLink(peer_id="hub-b", uri="ws://b:8876", batch_limit=10),
            PeerLink(peer_id="hub-c", uri="ws://c:8876", batch_limit=10),
        ],
        journal=PeerJournal(state),
        fetcher_factory=lambda link: addresses[link.peer_id],
        clock=clock,
        elapsed_clock=clock,
        backoff=BackoffPolicy(initial=1.0, factor=2.0, maximum=1.0),
    )


async def test_a_replaced_peer_journal_stops_only_that_peer(tmp_path: Path) -> None:
    """A new journal under a known peer fails closed, by empty page and by full page."""
    store_b = _store(tmp_path / "b.db", 3)
    store_c = _store(tmp_path / "c.db", 2)
    addresses = {"hub-b": _PeerAddress(store_b, 10), "hub-c": _PeerAddress(store_c, 10)}
    clock = _Clock()
    state = tmp_path / "state"
    daemon = _two_peer_daemon(state, addresses, clock)

    first = {peer.peer_id: peer for peer in (await daemon.run_cycle()).peers}
    journal = PeerJournal(state)
    assert (first["hub-b"].cursor, first["hub-c"].cursor) == (3, 2)
    assert journal.segment_state("hub-b").manifest.journal_instance == store_b.journal_instance()
    assert journal.segment_state("hub-c").manifest.journal_instance == store_c.journal_instance()

    replacement = _store(tmp_path / "b-new.db", 2)
    addresses["hub-b"].serve(replacement)
    store_c.append("task_update", {"n": 3})
    clock.now += 100.0
    second = {peer.peer_id: peer for peer in (await daemon.run_cycle()).peers}

    assert second["hub-b"].consecutive_failures == 1
    second_error = second["hub-b"].last_error
    assert second_error is not None and "journal instance changed" in second_error
    assert second["hub-b"].cursor == 3
    assert second["hub-c"].cursor == 3
    assert second["hub-c"].consecutive_failures == 0
    assert [event.seq for event in journal.read_events("hub-b")] == [1, 2, 3]

    for index in range(3):
        replacement.append("task_update", {"n": 10 + index})
    clock.now += 100.0
    third = {peer.peer_id: peer for peer in (await daemon.run_cycle()).peers}
    assert third["hub-b"].consecutive_failures == 2
    third_error = third["hub-b"].last_error
    assert third_error is not None and "journal instance changed" in third_error
    assert [event.seq for event in journal.read_events("hub-b")] == [1, 2, 3]
    for store in (store_b, store_c, replacement):
        store.close()


async def test_a_bound_peer_whose_fetcher_reports_nothing_is_refused(tmp_path: Path) -> None:
    """Verification is not switched off by a fetcher that lacks the observation."""
    store = _store(tmp_path / "b.db", 2)
    state = tmp_path / "state"
    address = _PeerAddress(store, 10)
    link = PeerLink(peer_id="hub-b", uri="ws://b:8876", batch_limit=10)
    bound = SyncDaemon(
        local_id="fleet-a",
        links=[link],
        journal=PeerJournal(state),
        fetcher_factory=lambda _link: address,
        clock=_Clock(),
    )
    await bound.run_cycle()

    async def plain(after_seq: int) -> list[StoredEvent]:
        return list(await address(after_seq))

    silent = SyncDaemon(
        local_id="fleet-a",
        links=[link],
        journal=PeerJournal(state),
        fetcher_factory=lambda _link: plain,
        clock=_Clock(),
    )
    status = (await silent.run_cycle()).peers[0]
    assert status.last_error is not None
    assert "stopped reporting its bound journal instance" in status.last_error
    assert status.cursor == 2
    store.close()


async def test_a_malformed_reported_instance_is_a_protocol_error(tmp_path: Path) -> None:
    """A fetcher that reports something other than an instance stops the drain."""

    class Odd:
        last_journal_instance = {"instance": "1" * 32, "floor": 0}

        async def __call__(self, _after_seq: int) -> list[StoredEvent]:
            return [_event(1)]

    journal = PeerJournal(tmp_path / "state")
    daemon = SyncDaemon(
        local_id="fleet-a",
        links=[PeerLink(peer_id="hub-b", uri="ws://b:8876", batch_limit=10)],
        journal=journal,
        fetcher_factory=lambda _link: Odd(),
        clock=_Clock(),
    )
    status = (await daemon.run_cycle()).peers[0]
    assert status.last_error is not None
    assert status.last_error.startswith("PeerDrainProtocolError")
    assert "not one" in status.last_error
    assert journal.cursor("hub-b") == 0


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


async def _wait_for_listener(port: int) -> None:
    deadline = time.monotonic() + HANG_GUARD_SECONDS
    while time.monotonic() < deadline:
        try:
            _reader, writer = await asyncio.open_connection("127.0.0.1", port)
        except OSError:
            await asyncio.sleep(0.01)
        else:
            writer.close()
            await writer.wait_closed()
            return
    pytest.fail(f"listener on port {port} did not become ready")


async def test_every_production_fetcher_reports_the_peer_journal_instance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each fetcher Fleet builds for sync exposes the served instance after a real read."""
    peer_store = EventStore(tmp_path / "peer.db")
    peer_store.append(
        EventKind.LEDGER_TASK,
        {"task_id": "t", "status": "open", "title": "bound", "created_at": 1.0, "updated_at": 1.0},
        durable=True,
    )
    served = peer_store.journal_instance()
    assert isinstance(served, JournalInstance)
    serving = write_multihub_test_material(tmp_path, hub_id="syn-peer", senders=("fleet-a",))
    hub = SynapseHub(
        hub_id="syn-peer",
        journal=peer_store,
        multihub_serving_policy=injected_serving_policy(serving),
    )
    port = _free_port()
    server = asyncio.create_task(hub.serve("127.0.0.1", port))
    uri = f"ws://127.0.0.1:{port}"
    # The trusted wrapper would pin TLS; this hub serves plain WebSocket, so the
    # wrapper is given Core's own default connector and otherwise runs unchanged.
    plain_connector = inspect.signature(network_fetcher).parameters["connector"].default
    monkeypatch.setattr(
        live_trust_fetcher, "pinned_connector_from_pem", lambda *_a, **_k: plain_connector
    )
    try:
        await _wait_for_listener(port)
        link = PeerLink(peer_id="syn-peer", uri=uri, batch_limit=10)
        open_factory = default_fetcher_factory("fleet-a")
        trust = make_live_trust(tmp_path, peer_id="syn-peer")
        trusted_factory = default_fetcher_factory("fleet-a", trust_by_peer={"syn-peer": trust})
        fetchers = {
            "store_fetcher": store_fetcher(peer_store),
            "network_fetcher": network_fetcher(uri, local_id="fleet-a", limit=10),
            "open link": open_factory(link),
            "trusted link": trusted_factory(link),
        }
        assert isinstance(fetchers["open link"], LiveTokenFetcher)
        assert isinstance(fetchers["trusted link"], LiveTrustFetcher)
        for name, fetcher in fetchers.items():
            events = await fetcher(0)
            assert [event.seq for event in events] == [1], name
            assert getattr(fetcher, "last_journal_instance", None) == served, name
    finally:
        server.cancel()
        with pytest.raises(asyncio.CancelledError):
            await server
        peer_store.close()


def _append_events_violations(tree: ast.AST) -> list[tuple[int, str]]:
    """Return each use of ``append_events`` that does not verify a reported instance."""
    called: set[int] = set()
    violations: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "append_events"
        ):
            continue
        called.add(id(node.func))
        keywords = {keyword.arg: keyword.value for keyword in node.keywords}
        if None in keywords:
            violations.append((node.lineno, "keywords passed through **"))
        instance = keywords.get("journal_instance")
        if instance is None or (isinstance(instance, ast.Constant) and instance.value is None):
            violations.append((node.lineno, "no reported journal_instance"))
        verify = keywords.get("verify_journal_instance")
        if not (isinstance(verify, ast.Constant) and verify.value is True):
            violations.append((node.lineno, "verify_journal_instance is not literally True"))
    for node in ast.walk(tree):
        unused_reference = id(node) not in called
        if isinstance(node, ast.Attribute) and node.attr == "append_events" and unused_reference:
            violations.append((node.lineno, "append_events used other than by a direct call"))
    return violations


def test_every_shipped_append_verifies_the_reported_instance() -> None:
    """Census every use of ``append_events`` in the shipped source: each must verify."""
    source_root = Path(__file__).resolve().parents[1] / "src"
    calls = 0
    violations: list[str] = []
    for path in sorted(source_root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        calls += sum(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "append_events"
            for node in ast.walk(tree)
        )
        relative = path.relative_to(source_root.parent)
        violations += [f"{relative}:{line}: {why}" for line, why in _append_events_violations(tree)]
    assert calls, "the census found no shipped append_events call"
    assert violations == []


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        ("journal.append_events(peer, events)", "no reported journal_instance"),
        (
            "journal.append_events(peer, events, journal_instance=seen)",
            "verify_journal_instance is not literally True",
        ),
        (
            "journal.append_events(peer, events, journal_instance=None)",
            "no reported journal_instance",
        ),
        (
            "journal.append_events(peer, events, journal_instance=seen,"
            " verify_journal_instance=False)",
            "verify_journal_instance is not literally True",
        ),
        ("journal.append_events(peer, events, **options)", "keywords passed through **"),
        ("append = journal.append_events", "append_events used other than by a direct call"),
    ],
)
def test_the_census_names_each_unverified_use(source: str, reason: str) -> None:
    """Each way of skipping the binding is reported, so the census cannot pass vacuously."""
    assert reason in [why for _line, why in _append_events_violations(ast.parse(source))]


def test_the_census_accepts_a_verified_call() -> None:
    """A direct call that verifies the reported instance has no violation."""
    tree = ast.parse(
        "journal.append_events(peer, events, journal_instance=seen, verify_journal_instance=True)"
    )
    assert _append_events_violations(tree) == []
