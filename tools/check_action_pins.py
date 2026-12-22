# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — remote GitHub Actions commit-pin verifier
"""Verify that every external workflow action is pinned to a Git commit."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import ssl
import sys
from collections import defaultdict
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast
from urllib.parse import urlsplit

import yaml

ACTION_REFERENCE_PATTERN: Final = re.compile(
    r"^(?P<repository>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)"
    r"(?:/[A-Za-z0-9_.-]+)*@(?P<sha>[0-9a-f]{40})$"
)
GITHUB_API_BASE: Final = "https://api.github.com"
HTTP_TIMEOUT_SECONDS: Final = 30
MAX_RESPONSE_BYTES: Final = 1_048_576
LOOPBACK_HOSTS: Final = frozenset({"127.0.0.1", "::1", "localhost"})


class ActionPinError(ValueError):
    """Raised when an action pin cannot be proven to be a remote commit."""


@dataclass(frozen=True, order=True)
class ActionPin:
    """One external action revision and the workflows that consume it."""

    repository: str
    sha: str
    action: str
    workflows: tuple[str, ...]


def _workflow_paths(root: Path) -> tuple[Path, ...]:
    workflow_dir = root / ".github" / "workflows"
    if workflow_dir.is_symlink() or not workflow_dir.is_dir():
        raise ActionPinError("workflow directory is missing or unsafe")
    paths = tuple(
        sorted(
            path
            for pattern in ("*.yml", "*.yaml")
            for path in workflow_dir.glob(pattern)
            if path.is_file() and not path.is_symlink()
        )
    )
    if not paths:
        raise ActionPinError("workflow directory contains no YAML workflows")
    return paths


def _uses_values(value: object) -> Iterator[str]:
    if isinstance(value, Mapping):
        mapping = cast(Mapping[object, object], value)
        for key, child in mapping.items():
            if key == "uses":
                if not isinstance(child, str):
                    raise ActionPinError("workflow action reference must be a string")
                yield child
            yield from _uses_values(child)
    elif isinstance(value, list):
        for child in value:
            yield from _uses_values(child)


def discover_action_pins(root: Path) -> tuple[ActionPin, ...]:
    """Return every immutable external action reference in repository workflows.

    Parameters
    ----------
    root:
        Repository root containing ``.github/workflows``.

    Returns
    -------
    tuple[ActionPin, ...]
        Unique action revisions with their consuming workflow names.

    Raises
    ------
    ActionPinError
        If a workflow is malformed or an external action lacks a 40-hex pin.
    """
    occurrences: defaultdict[tuple[str, str, str], set[str]] = defaultdict(set)
    for path in _workflow_paths(root):
        try:
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise ActionPinError(f"{path.name} cannot be decoded: {exc}") from exc
        if not isinstance(document, Mapping):
            raise ActionPinError(f"{path.name} must contain one YAML mapping")
        for uses in _uses_values(document):
            if uses.startswith("./"):
                continue
            match = ACTION_REFERENCE_PATTERN.fullmatch(uses)
            if match is None:
                raise ActionPinError(f"{path.name} external action lacks a 40-hex pin: {uses!r}")
            action, _separator, sha = uses.rpartition("@")
            repository = match.group("repository")
            occurrences[(repository, sha, action)].add(path.name)

    if not occurrences:
        raise ActionPinError("workflows contain no external action pins")
    return tuple(
        ActionPin(
            repository=repository,
            sha=sha,
            action=action,
            workflows=tuple(sorted(workflows)),
        )
        for (repository, sha, action), workflows in sorted(occurrences.items())
    )


def _connection(
    api_base: str,
    ssl_context: ssl.SSLContext | None,
) -> tuple[http.client.HTTPConnection, str]:
    parsed = urlsplit(api_base)
    if (
        parsed.hostname is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ActionPinError("GitHub API base must be an origin without credentials or query")
    if parsed.scheme == "https":
        connection: http.client.HTTPConnection = http.client.HTTPSConnection(
            parsed.hostname,
            parsed.port,
            timeout=HTTP_TIMEOUT_SECONDS,
            context=ssl_context,
        )
    elif parsed.scheme == "http" and parsed.hostname in LOOPBACK_HOSTS:
        connection = http.client.HTTPConnection(
            parsed.hostname,
            parsed.port,
            timeout=HTTP_TIMEOUT_SECONDS,
        )
    else:
        raise ActionPinError("GitHub API base must use HTTPS or a loopback test origin")
    return connection, parsed.path.rstrip("/")


def _read_commit_object(
    api_base: str,
    path: str,
    headers: Mapping[str, str],
    ssl_context: ssl.SSLContext | None,
) -> tuple[int, bytes]:
    connection, base_path = _connection(api_base, ssl_context)
    try:
        connection.request("GET", f"{base_path}{path}", headers=dict(headers))
        response = connection.getresponse()
        return response.status, response.read(MAX_RESPONSE_BYTES + 1)
    finally:
        connection.close()


def _verify_commit_object(
    api_base: str,
    repository: str,
    revision: str,
    ssl_context: ssl.SSLContext | None,
    token: str | None,
) -> None:
    path = f"/repos/{repository}/git/commits/{revision}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "synapse-fleet-action-pin-verifier",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        # An unauthenticated runner shares a per-address limit of 60 requests an
        # hour, which another job may already have spent; the limit then reads as 403.
        headers["Authorization"] = f"Bearer {token}"
    try:
        try:
            status, payload = _read_commit_object(api_base, path, headers, ssl_context)
        except (OSError, http.client.HTTPException):
            # The connection failed before an answer. An answer is final, whatever
            # its status, so only this case reads again, and only once.
            status, payload = _read_commit_object(api_base, path, headers, ssl_context)
    except (OSError, http.client.HTTPException) as exc:
        raise ActionPinError(
            f"{repository}@{revision} commit-object request failed twice: {exc}"
        ) from exc
    if len(payload) > MAX_RESPONSE_BYTES:
        raise ActionPinError(
            f"{repository}@{revision} commit-object response exceeds the byte limit"
        )
    if status != http.client.OK:
        raise ActionPinError(
            f"{repository}@{revision} is not a commit object in its official "
            f"GitHub repository (HTTP {status})"
        )
    try:
        document = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ActionPinError(
            f"{repository}@{revision} commit-object response is not valid JSON"
        ) from exc
    if not isinstance(document, Mapping) or document.get("sha") != revision:
        raise ActionPinError(
            f"{repository}@{revision} commit-object response does not bind the requested SHA"
        )


def verify_action_pins(
    root: Path,
    *,
    api_base: str = GITHUB_API_BASE,
    ssl_context: ssl.SSLContext | None = None,
    token: str | None = None,
) -> tuple[ActionPin, ...]:
    """Read action pins from the official Git database and require commits.

    Parameters
    ----------
    root:
        Repository root containing the workflows to verify.
    api_base:
        GitHub Git Database API origin. HTTPS is mandatory except for loopback
        contract-test servers.
    ssl_context:
        Optional trust context for a private GitHub Enterprise API.
    token:
        Optional read token sent to ``api_base`` only, as a bearer credential.

    Returns
    -------
    tuple[ActionPin, ...]
        The source-verified action pins.

    Raises
    ------
    ActionPinError
        If the official Git database does not expose the revision as a commit.
    """
    pins = discover_action_pins(root)
    for repository, revision in sorted({(pin.repository, pin.sha) for pin in pins}):
        _verify_commit_object(api_base, repository, revision, ssl_context, token)
    return pins


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", default=Path.cwd(), type=Path)
    parser.add_argument("--api-base", default=GITHUB_API_BASE)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Verify all external action pins and return a shell status."""
    arguments = _parser().parse_args(argv)
    root = arguments.root.resolve()
    try:
        pins = verify_action_pins(
            root, api_base=arguments.api_base, token=os.environ.get("GITHUB_TOKEN") or None
        )
    except ActionPinError as exc:
        print(f"Action pins: FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"Action pins: PASS ({len(pins)} references)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
