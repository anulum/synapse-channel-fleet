# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — forward-backlog health documents and the health probe
"""Parse Core's ``message_forward`` health field and probe ``/health``.

The probe tests run real loopback HTTP and HTTPS servers. They answer as a hub
would, or as a broken or hostile endpoint would, so each failure path is
exercised over a real socket.
"""

import asyncio
import json
import math
import ssl
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from hang_guard import HANG_GUARD_SECONDS
from multihub_serving_test_support import write_multihub_test_material
from synapse_fleet.forward_backlog import (
    DEFAULT_FORWARD_BACKLOG_WARN_SECONDS,
    MAX_HEALTH_BYTES,
    ForwardBacklog,
    ForwardBacklogError,
    fetch_health_document,
    forward_backlog_prober,
    forward_backlog_warnings,
    health_endpoint,
    parse_forward_backlog,
    render_forward_backlog,
)
from synapse_fleet.pinned_transport import pinned_ssl_context
from synapse_fleet.token_source import TokenFileSource, TokenSourceError


def test_a_backlog_is_parsed_per_peer_hub_in_name_order():
    document = {
        "status": "ok",
        "message_forward": {
            "server": {"pending": 1, "oldest_pending_seconds": 10},
            "laptop": {"pending": 2, "oldest_pending_seconds": 60.5, "later_field": True},
        },
    }
    assert parse_forward_backlog(document) == (
        ForwardBacklog(peer_hub="laptop", pending=2, oldest_pending_seconds=60.5),
        ForwardBacklog(peer_hub="server", pending=1, oldest_pending_seconds=10.0),
    )
    assert parse_forward_backlog({"message_forward": {}}) == ()


def test_a_hub_without_the_field_reports_no_backlog_view():
    """Core before 0.99.30 served /health without message_forward."""
    assert parse_forward_backlog({"status": "ok", "version": "0.99.29"}) is None


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([], "must be a JSON object"),
        ({"message_forward": []}, "message_forward must be an object"),
        ({"message_forward": {"laptop": 3}}, "need pending and oldest_pending_seconds"),
        ({"message_forward": {"laptop": {"pending": 1}}}, "need pending"),
        (
            {"message_forward": {"laptop": {"pending": True, "oldest_pending_seconds": 1}}},
            "pending must be a nonnegative integer",
        ),
        (
            {"message_forward": {"laptop": {"pending": -1, "oldest_pending_seconds": 1}}},
            "pending must be a nonnegative integer",
        ),
        (
            {"message_forward": {"laptop": {"pending": "1", "oldest_pending_seconds": 1}}},
            "pending must be a nonnegative integer",
        ),
        (
            {"message_forward": {"laptop": {"pending": 1, "oldest_pending_seconds": math.nan}}},
            "finite and nonnegative",
        ),
        (
            {"message_forward": {"laptop": {"pending": 1, "oldest_pending_seconds": -0.5}}},
            "finite and nonnegative",
        ),
        (
            {"message_forward": {"laptop": {"pending": 1, "oldest_pending_seconds": 10**400}}},
            "finite and nonnegative",
        ),
        (
            {"message_forward": {"laptop": {"pending": 1, "oldest_pending_seconds": False}}},
            "finite and nonnegative",
        ),
        (
            {"message_forward": {"laptop": {"pending": 1, "oldest_pending_seconds": "1"}}},
            "finite and nonnegative",
        ),
        (
            {"message_forward": {"": {"pending": 1, "oldest_pending_seconds": 1}}},
            "invalid peer hub",
        ),
        (
            {"message_forward": {"lap\x1btop": {"pending": 1, "oldest_pending_seconds": 1}}},
            "invalid peer hub",
        ),
        (
            {"message_forward": {"x" * 257: {"pending": 1, "oldest_pending_seconds": 1}}},
            "invalid peer hub",
        ),
    ],
)
def test_a_malformed_document_is_refused(document, message):
    with pytest.raises(ForwardBacklogError, match=message):
        parse_forward_backlog(document)


def test_only_waiting_forwards_older_than_the_limit_warn():
    backlog = (
        ForwardBacklog("laptop", 2, 301.0),
        ForwardBacklog("server", 1, 300.0),
        ForwardBacklog("idle", 0, 900.0),
    )
    assert forward_backlog_warnings(backlog, max_age_seconds=300.0) == (
        "forward backlog to laptop: 2 pending, oldest 301s",
    )
    assert DEFAULT_FORWARD_BACKLOG_WARN_SECONDS == 300.0


def test_the_backlog_renders_on_one_line():
    assert render_forward_backlog(()) == "none"
    assert (
        render_forward_backlog((ForwardBacklog("laptop", 2, 61.4), ForwardBacklog("s", 1, 0.0)))
        == "laptop=2 (oldest 61s), s=1 (oldest 0s)"
    )


def test_the_health_endpoint_shares_the_hub_port():
    assert health_endpoint("ws://hub.example") == ("http", "hub.example", 80)
    assert health_endpoint("wss://hub.example") == ("https", "hub.example", 443)
    assert health_endpoint("wss://10.0.0.2:8876/") == ("https", "10.0.0.2", 8876)
    for bad in ("http://hub.example", "ws://", "ws://hub:99999"):
        with pytest.raises(ForwardBacklogError, match="peer uri"):
            health_endpoint(bad)


class _Answer:
    """What the loopback endpoint answers, and what it saw."""

    def __init__(self, status=200, body=b"{}"):
        self.status = status
        self.body = body
        self.authorization = []


@contextmanager
def _endpoint(answer, *, tls_context=None) -> Iterator[str]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            answer.authorization.append(self.headers.get("Authorization"))
            assert self.path == "/health"
            self.send_response(answer.status)
            self.send_header("Content-Length", str(len(answer.body)))
            self.end_headers()
            self.wfile.write(answer.body)

        def log_message(self, _format, *_args):
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if tls_context is not None:
        tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    scheme = "ws" if tls_context is None else "wss"
    host = "127.0.0.1" if tls_context is None else "localhost"
    try:
        yield f"{scheme}://{host}:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=HANG_GUARD_SECONDS)


def test_the_probe_sends_the_bearer_and_decodes_the_document():
    answer = _Answer(body=json.dumps({"message_forward": {}}).encode())
    with _endpoint(answer) as uri:
        document = fetch_health_document(uri, token="t0k", ssl_context=None)
        open_document = fetch_health_document(uri, token=None, ssl_context=None)
    assert document == open_document == {"message_forward": {}}
    assert answer.authorization == ["Bearer t0k", None]


@pytest.mark.parametrize(
    ("status", "body", "message"),
    [
        (401, b"", "unauthorised: check the health token_file"),
        (403, b"metrics disabled", "HTTP 403: metrics disabled"),
        (404, b"", "HTTP 404$"),
        (500, b"boom\x00\nsecret-t0k", "HTTP 500: boom <redacted>"),
        (200, b"not json", "not UTF-8 JSON"),
        (200, b"\xff\xfe", "not UTF-8 JSON"),
        (200, b"[" * 200_000 + b"]" * 200_000, "not UTF-8 JSON"),
        (200, b" " * (MAX_HEALTH_BYTES + 1), "exceeds"),
    ],
)
def test_a_refused_or_unusable_answer_fails_the_probe(status, body, message):
    with _endpoint(_Answer(status=status, body=body)) as uri:
        with pytest.raises(ForwardBacklogError, match=message) as refused:
            fetch_health_document(uri, token="secret-t0k", ssl_context=None)
    assert "secret-t0k" not in str(refused.value)


def test_an_unreachable_hub_fails_the_probe():
    with _endpoint(_Answer()) as uri:
        pass
    with pytest.raises(ForwardBacklogError, match="health probe failed: ConnectionRefusedError"):
        fetch_health_document(uri, token="t0k", ssl_context=None, timeout=2.0)


def _tls_server_context(material):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(material.server_certificate), str(material.server_key))
    return context


def test_a_tls_hub_is_probed_through_the_pin_and_refused_without_it(tmp_path):
    material = write_multihub_test_material(tmp_path, hub_id="hub-a", senders=("fleet-a",))
    answer = _Answer(body=json.dumps({"message_forward": {}}).encode())
    context = _tls_server_context(material)
    with _endpoint(answer, tls_context=context) as uri:
        assert context.minimum_version == ssl.TLSVersion.TLSv1_2
        pinned = fetch_health_document(
            uri, token=None, ssl_context=pinned_ssl_context(material.server_certificate)
        )
        with pytest.raises(ForwardBacklogError, match="SSLCertVerificationError"):
            fetch_health_document(uri, token=None, ssl_context=None)
    assert pinned == {"message_forward": {}}


def test_the_prober_reads_the_token_file_on_every_probe(tmp_path):
    token_file = tmp_path / "health.token"
    token_file.write_text("first\n", encoding="utf-8")
    token_file.chmod(0o600)
    source = TokenFileSource(path=token_file, peer_id="hub-a")
    answer = _Answer(
        body=json.dumps(
            {"message_forward": {"laptop": {"pending": 1, "oldest_pending_seconds": 2}}}
        ).encode()
    )
    with _endpoint(answer) as uri:
        probe = forward_backlog_prober(uri, token_source=source, ssl_context=None)
        first = asyncio.run(probe())
        token_file.write_text("second\n", encoding="utf-8")
        second = asyncio.run(probe())
        token_file.chmod(0o644)
        with pytest.raises(TokenSourceError, match="mode 0400 or 0600"):
            asyncio.run(probe())
        open_probe = forward_backlog_prober(uri, token_source=None, ssl_context=None)
        opened = asyncio.run(open_probe())
    assert first == second == opened == (ForwardBacklog("laptop", 1, 2.0),)
    assert answer.authorization == ["Bearer first", "Bearer second", None]
