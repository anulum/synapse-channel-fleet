# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — remote action commit-pin verifier tests
from __future__ import annotations

import datetime as dt
import importlib.util
import ipaddress
import json
import runpy
import shutil
import ssl
import sys
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from hang_guard import HANG_GUARD_SECONDS

ROOT = Path(__file__).parents[1]


def _load_tool(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


TOOL = _load_tool("check_action_pins")
ActionPinError = TOOL.ActionPinError
discover_action_pins = TOOL.discover_action_pins
verify_action_pins = TOOL.verify_action_pins


def _workflow(root: Path, revision: str, *, suffix: str = ".yml") -> Path:
    path = root / ".github" / "workflows" / f"verify{suffix}"
    path.parent.mkdir(parents=True)
    path.write_text(
        "name: verify\njobs:\n  check:\n    steps:\n"
        f"      - uses: owner/action@{revision}\n"
        f"      - uses: owner/action@{revision}\n",
        encoding="utf-8",
    )
    return path


def _commit_payload(revision: str) -> bytes:
    return json.dumps({"sha": revision}, separators=(",", ":")).encode()


@contextmanager
def _git_database_api(
    responses: Mapping[str, tuple[int, bytes]],
    *,
    server_context: ssl.SSLContext | None = None,
    authorizations: list[str | None] | None = None,
    dropped: int = 0,
) -> Iterator[tuple[str, list[str]]]:
    """Serve ``responses``; close the first ``dropped`` requests without an answer.

    This server takes the place of GitHub's Git database API, the only part of these tests that
    is not real: the verifier runs unchanged over real sockets, HTTP and TLS. GitHub cannot be
    asked to drop a connection, to answer with malformed or oversized data, or to count the reads
    it received. The security workflow runs the same verifier against GitHub itself.
    """
    requests: list[str] = []

    class GitDatabaseHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            requests.append(self.path)
            if authorizations is not None:
                authorizations.append(self.headers.get("Authorization"))
            if len(requests) <= dropped:
                self.close_connection = True
                return
            revision = self.path.rsplit("/", 1)[-1]
            status, body = responses.get(
                revision,
                (HTTPStatus.NOT_FOUND, b'{"message":"Not Found"}'),
            )
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format: str, *_args: Any) -> None:
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), GitDatabaseHandler)
    scheme = "http"
    if server_context is not None:
        server.socket = server_context.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = int(server.server_address[1])
        yield f"{scheme}://127.0.0.1:{port}", requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=HANG_GUARD_SECONDS)


def _tls_contexts(tmp_path: Path) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    certfile = tmp_path / "api-cert.pem"
    keyfile = tmp_path / "api-key.pem"
    certfile.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.minimum_version = ssl.TLSVersion.TLSv1_2
    server_context.load_cert_chain(certfile, keyfile)
    client_context = ssl.create_default_context(cafile=str(certfile))
    return server_context, client_context


def test_source_verifier_accepts_commit_and_rejects_annotated_tag(
    tmp_path: Path,
) -> None:
    commit_sha = "a" * 40
    tag_sha = "b" * 40
    root = tmp_path / "repository"
    workflow = _workflow(root, commit_sha)

    responses = {
        commit_sha: (HTTPStatus.OK, _commit_payload(commit_sha)),
        tag_sha: (HTTPStatus.NOT_FOUND, b'{"message":"Not Found"}'),
    }
    with _git_database_api(responses) as (api_base, requests):
        pins = verify_action_pins(root, api_base=api_base)
        assert [(pin.repository, pin.sha, pin.workflows) for pin in pins] == [
            ("owner/action", commit_sha, ("verify.yml",))
        ]

        workflow.write_text(
            workflow.read_text(encoding="utf-8").replace(commit_sha, tag_sha),
            encoding="utf-8",
        )
        with pytest.raises(ActionPinError, match="not a commit object.*HTTP 404"):
            verify_action_pins(root, api_base=api_base)

    assert requests == [
        f"/repos/owner/action/git/commits/{commit_sha}",
        f"/repos/owner/action/git/commits/{tag_sha}",
    ]


def test_source_verifier_sends_a_given_token_and_none_otherwise(tmp_path: Path) -> None:
    """A read token goes to the API as a bearer credential; without one, no header is sent."""
    revision = "a" * 40
    root = tmp_path / "repository"
    _workflow(root, revision)
    seen: list[str | None] = []
    responses = {revision: (HTTPStatus.OK, _commit_payload(revision))}
    with _git_database_api(responses, authorizations=seen) as (api_base, _requests):
        verify_action_pins(root, api_base=api_base, token="read-token")
        verify_action_pins(root, api_base=api_base)
    assert seen == ["Bearer read-token", None]


def test_cli_reads_the_token_from_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The command sends ``GITHUB_TOKEN`` when set and nothing when it is empty."""
    revision = "a" * 40
    root = tmp_path / "repository"
    _workflow(root, revision)
    seen: list[str | None] = []
    responses = {revision: (HTTPStatus.OK, _commit_payload(revision))}
    with _git_database_api(responses, authorizations=seen) as (api_base, _requests):
        monkeypatch.setenv("GITHUB_TOKEN", "job-token")
        assert TOOL.main([str(root), "--api-base", api_base]) == 0
        monkeypatch.setenv("GITHUB_TOKEN", "")
        assert TOOL.main([str(root), "--api-base", api_base]) == 0
    assert seen == ["Bearer job-token", None]


def test_source_verifier_uses_a_real_tls_git_database_contract(tmp_path: Path) -> None:
    commit_sha = "c" * 40
    root = tmp_path / "repository"
    _workflow(root, commit_sha)
    server_context, client_context = _tls_contexts(tmp_path)

    with _git_database_api(
        {commit_sha: (HTTPStatus.OK, _commit_payload(commit_sha))},
        server_context=server_context,
    ) as (api_base, _requests):
        assert verify_action_pins(root, api_base=api_base, ssl_context=client_context)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("[\n", "cannot be decoded"),
        ("[]\n", "one YAML mapping"),
        ("name: test\njobs:\n  check:\n    uses: 7\n", "must be a string"),
        ("name: test\njobs:\n  check:\n    uses: owner/action@v1\n", "lacks a 40-hex pin"),
        ("name: test\njobs:\n  check:\n    uses: ./local\n", "no external action pins"),
    ],
)
def test_discovery_rejects_malformed_or_unpinned_workflows(
    tmp_path: Path,
    content: str,
    message: str,
) -> None:
    path = tmp_path / ".github" / "workflows" / "bad.yaml"
    path.parent.mkdir(parents=True)
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ActionPinError, match=message):
        discover_action_pins(tmp_path)


def test_discovery_rejects_missing_empty_and_unsafe_workflow_directories(
    tmp_path: Path,
) -> None:
    with pytest.raises(ActionPinError, match="missing or unsafe"):
        discover_action_pins(tmp_path)

    workflow_dir = tmp_path / ".github" / "workflows"
    workflow_dir.mkdir(parents=True)
    with pytest.raises(ActionPinError, match="no YAML"):
        discover_action_pins(tmp_path)

    shutil.rmtree(workflow_dir)
    workflow_dir.symlink_to(tmp_path)
    with pytest.raises(ActionPinError, match="missing or unsafe"):
        discover_action_pins(tmp_path)


@pytest.mark.parametrize(
    ("status", "body", "message"),
    [
        (HTTPStatus.OK, b"{", "not valid JSON"),
        (HTTPStatus.OK, b"[]", "does not bind"),
        (HTTPStatus.OK, _commit_payload("0" * 40), "does not bind"),
        (HTTPStatus.OK, b"x" * (1_048_576 + 1), "exceeds the byte limit"),
        (HTTPStatus.SERVICE_UNAVAILABLE, b"{}", "not a commit object.*HTTP 503"),
    ],
)
def test_verifier_rejects_unbound_or_invalid_api_responses(
    tmp_path: Path,
    status: int,
    body: bytes,
    message: str,
) -> None:
    revision = "d" * 40
    root = tmp_path / "repository"
    _workflow(root, revision)
    with _git_database_api({revision: (status, body)}) as (api_base, _requests):
        with pytest.raises(ActionPinError, match=message):
            verify_action_pins(root, api_base=api_base)


@pytest.mark.parametrize(
    ("api_base", "message"),
    [
        ("http://example.com", "HTTPS or a loopback"),
        ("https://user@example.com", "without credentials or query"),
        ("https://api.example.com?token=bad", "without credentials or query"),
        ("not-an-origin", "without credentials or query"),
    ],
)
def test_verifier_rejects_unsafe_api_origins(
    tmp_path: Path,
    api_base: str,
    message: str,
) -> None:
    root = tmp_path / "repository"
    _workflow(root, "e" * 40)
    with pytest.raises(ActionPinError, match=message):
        verify_action_pins(root, api_base=api_base)


def test_a_read_lost_on_the_way_is_repeated_once(tmp_path: Path) -> None:
    revision = "a" * 40
    root = tmp_path / "repository"
    _workflow(root, revision)
    responses = {revision: (HTTPStatus.OK, _commit_payload(revision))}
    with _git_database_api(responses, dropped=1) as (api_base, requests):
        pins = verify_action_pins(root, api_base=api_base)
    assert [pin.sha for pin in pins] == [revision]
    assert len(requests) == 2

    with (
        _git_database_api(responses, dropped=2) as (api_base, requests),
        pytest.raises(ActionPinError, match="request failed twice"),
    ):
        verify_action_pins(root, api_base=api_base)
    assert len(requests) == 2


@pytest.mark.parametrize("status", [HTTPStatus.NOT_FOUND, HTTPStatus.BAD_GATEWAY])
def test_an_answer_from_the_api_is_final(tmp_path: Path, status: HTTPStatus) -> None:
    revision = "b" * 40
    root = tmp_path / "repository"
    _workflow(root, revision)
    with (
        _git_database_api({revision: (status, b"{}")}) as (api_base, requests),
        pytest.raises(ActionPinError, match=f"HTTP {status.value}"),
    ):
        verify_action_pins(root, api_base=api_base)
    assert len(requests) == 1


def test_cli_and_network_failures_are_bounded(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    revision = "f" * 40
    root = tmp_path / "repository"
    _workflow(root, revision)
    with _git_database_api({revision: (HTTPStatus.OK, _commit_payload(revision))}) as (
        api_base,
        _requests,
    ):
        assert TOOL.main([str(root), "--api-base", api_base]) == 0
        assert "PASS (1 references)" in capsys.readouterr().out

    assert TOOL.main([str(root), "--api-base", api_base]) == 1
    assert "commit-object request failed twice" in capsys.readouterr().err


def test_script_entrypoint_uses_the_live_verifier(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    revision = "1" * 40
    root = tmp_path / "repository"
    _workflow(root, revision)
    with _git_database_api({revision: (HTTPStatus.OK, _commit_payload(revision))}) as (
        api_base,
        _requests,
    ):
        monkeypatch.setattr(
            sys,
            "argv",
            [
                str(ROOT / "tools" / "check_action_pins.py"),
                str(root),
                "--api-base",
                api_base,
            ],
        )
        with pytest.raises(SystemExit, match="0"):
            runpy.run_path(str(ROOT / "tools" / "check_action_pins.py"), run_name="__main__")
