# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — WCAG 2.2 AA audit of every page of the built documentation site
"""Audit the strictly built documentation site with axe-core in the runner's Chrome.

``extract`` takes ``package/axe.min.js`` out of the npm tarball of axe-core. It
reads that single regular member, and the script must match its pinned SHA-256.
The tarball's own digest is checked by the workflow before this runs, and nothing
is unpacked into the repository.

``audit`` serves the built site on ``127.0.0.1`` with an ephemeral port and opens
every HTML page in Chrome through Playwright. It runs axe-core with the WCAG 2.0,
2.1 and 2.2 A and AA tags and no rule disabled. A page fails on any violation, an
HTTP status outside 200–399 or no response, an uncaught page error, or a request to any origin
other than the local server. The last condition makes the run a live check that
the private site loads nothing from a third party.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import importlib
import os
import sys
import tarfile
import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Final, Protocol
from urllib.parse import urlsplit

WCAG_TAGS: Final = ("wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa")
"""The normative WCAG tags axe-core runs; no rule is disabled."""
AXE_MEMBER: Final = "package/axe.min.js"
MAX_AXE_BYTES: Final = 4 * 1024 * 1024
AXE_RUN: Final = (
    "async (tags) => {"
    " const result = await axe.run(document, {runOnly: {type: 'tag', values: tags}});"
    " return result.violations.map((v) => ({id: v.id, impact: v.impact,"
    " targets: v.nodes.map((n) => n.target.join(' '))}));"
    " }"
)


class AccessibilityError(Exception):
    """The site, the axe-core script or a page cannot be audited."""


@dataclass(frozen=True)
class Violation:
    """One axe-core rule that a page breaks.

    Attributes
    ----------
    rule : str
        The axe-core rule id.
    impact : str
        The reported impact, or ``unknown`` when axe gives none.
    targets : tuple of str
        CSS selectors of the offending elements.
    """

    rule: str
    impact: str
    targets: tuple[str, ...]


@dataclass
class PageResult:
    """What one page load and audit observed.

    Attributes
    ----------
    status : int
        The HTTP status of the page itself; 0 when no response arrived.
    violations : list of Violation
        The axe-core violations.
    page_errors : list of str
        Uncaught errors the page raised.
    requests : list of str
        Every URL the page requested.
    """

    status: int
    violations: list[Violation] = field(default_factory=list)
    page_errors: list[str] = field(default_factory=list)
    requests: list[str] = field(default_factory=list)


class PageAuditor(Protocol):
    """Loads one URL in a browser and audits it."""

    def __call__(self, url: str) -> PageResult:
        """Return what loading and auditing ``url`` observed."""


def extract_axe(tarball: Path, output: Path, *, sha256: str) -> None:
    """Write ``package/axe.min.js`` from the axe-core tarball, checked against its digest.

    Parameters
    ----------
    tarball : pathlib.Path
        The npm tarball of axe-core, whose own digest the workflow has verified.
    output : pathlib.Path
        A new file for the script; an existing file is refused.
    sha256 : str
        The pinned hexadecimal SHA-256 of the script.

    Raises
    ------
    AccessibilityError
        The member is missing, not a single regular file, too large, or of another digest.
    """
    with tarfile.open(tarball, mode="r:gz") as archive:
        members = [member for member in archive.getmembers() if member.name == AXE_MEMBER]
        if len(members) != 1 or not members[0].isreg():
            raise AccessibilityError(f"{tarball}: {AXE_MEMBER} is not one regular file")
        if members[0].size > MAX_AXE_BYTES:
            raise AccessibilityError(
                f"{tarball}: {AXE_MEMBER} is larger than {MAX_AXE_BYTES} bytes"
            )
        handle = archive.extractfile(members[0])
        if handle is None:
            raise AccessibilityError(f"{tarball}: {AXE_MEMBER} cannot be read")
        with handle:
            script = handle.read(MAX_AXE_BYTES + 1)
    digest = hashlib.sha256(script).hexdigest()
    if digest != sha256:
        raise AccessibilityError(f"{AXE_MEMBER}: SHA-256 {digest} is not the pinned {sha256}")
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(script)


def site_pages(site: Path) -> list[str]:
    """Return the URL path of every HTML page of the built site, in a stable order.

    Raises
    ------
    AccessibilityError
        The site has no HTML page.
    """
    pages = sorted(
        "/" + path.relative_to(site).as_posix().removesuffix("index.html")
        for path in site.rglob("*.html")
    )
    if not pages:
        raise AccessibilityError(f"{site}: the built site has no HTML page")
    return pages


class _QuietHandler(SimpleHTTPRequestHandler):
    """Serve files without writing an access log line per request."""

    def log_message(self, message: str, *args: Any) -> None:
        """Drop the access log; failures surface through the audit instead."""


@contextmanager
def serve(site: Path) -> Iterator[str]:
    """Serve ``site`` on ``127.0.0.1`` with an ephemeral port and yield its origin."""
    handler = functools.partial(_QuietHandler, directory=str(site))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        yield f"http://{host!s}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def is_foreign(url: str, origin: str) -> bool:
    """Return whether ``url`` leaves ``origin``; ``data:`` and ``blob:`` URLs stay in the page."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}" != origin and parts.scheme not in ("data", "blob")


def page_problems(page: str, origin: str, result: PageResult) -> list[str]:
    """Return one line per problem that ``result`` shows for ``page``."""
    problems: list[str] = []
    if not 200 <= result.status < 400:
        problems.append(f"{page}: HTTP status {result.status}")
    problems += [f"{page}: page error: {error}" for error in result.page_errors]
    problems += [
        f"{page}: request outside the local site: {url}"
        for url in result.requests
        if is_foreign(url, origin)
    ]
    for violation in result.violations:
        targets = ", ".join(violation.targets)
        problems.append(f"{page}: {violation.rule} ({violation.impact}): {targets}")
    return problems


def audit_site(site: Path, origin: str, auditor: PageAuditor) -> tuple[int, list[str]]:
    """Audit every page of ``site`` served at ``origin``.

    Returns
    -------
    tuple of int and list of str
        The number of pages audited and every problem found.
    """
    pages = site_pages(site)
    problems: list[str] = []
    for page in pages:
        problems += page_problems(page, origin, auditor(origin + page))
    return len(pages), problems


def _violations(raw: object) -> list[Violation]:
    """Turn the list ``AXE_RUN`` returns into violations."""
    if not isinstance(raw, list):
        raise AccessibilityError("axe-core returned no violation list")
    found: list[Violation] = []
    for item in raw:
        if not isinstance(item, dict):
            raise AccessibilityError("axe-core returned a malformed violation")
        impact = item.get("impact") or "unknown"
        targets = tuple(str(target) for target in item.get("targets", []))
        found.append(Violation(str(item.get("id")), str(impact), targets))
    return found


@contextmanager
def chrome_auditor(
    axe_script: str, *, loader: Callable[[str], Any] = importlib.import_module
) -> Iterator[tuple[PageAuditor, str]]:
    """Yield an auditor that uses the runner's Chrome, and the Chrome version.

    Playwright drives the installed Google Chrome (``channel="chrome"``); no browser
    is downloaded. A request to another origin is aborted before it is sent and
    still recorded, so it fails the page without leaving the runner. ``loader``
    imports ``playwright.sync_api`` and is replaced in tests.
    """
    playwright_api = loader("playwright.sync_api")
    with playwright_api.sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=True)
        try:

            def audit(url: str) -> PageResult:
                page = browser.new_page()
                result = PageResult(status=0)
                parts = urlsplit(url)
                origin = f"{parts.scheme}://{parts.netloc}"
                page.route(
                    "**/*",
                    lambda route: (
                        route.abort()
                        if is_foreign(route.request.url, origin)
                        else route.continue_()
                    ),
                )
                page.on("request", lambda request: result.requests.append(request.url))
                page.on("pageerror", lambda error: result.page_errors.append(str(error)))
                try:
                    response = page.goto(url, wait_until="load")
                    result.status = response.status if response is not None else 0
                    page.add_script_tag(content=axe_script)
                    result.violations = _violations(page.evaluate(AXE_RUN, list(WCAG_TAGS)))
                finally:
                    page.close()
                return result

            yield audit, str(browser.version)
        finally:
            browser.close()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit the built documentation site with axe-core."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    extract = commands.add_parser("extract", help="take axe.min.js out of the axe-core tarball")
    extract.add_argument("--tarball", type=Path, required=True)
    extract.add_argument("--output", type=Path, required=True)
    extract.add_argument("--sha256", required=True)
    audit = commands.add_parser("audit", help="audit every page of the built site")
    audit.add_argument("--site", type=Path, required=True)
    audit.add_argument("--axe", type=Path, required=True)
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    auditor_factory: Callable[[str], Any] = chrome_auditor,
) -> int:
    """Run ``extract`` or ``audit`` and return a shell status.

    Parameters
    ----------
    argv : sequence of str, optional
        Command arguments, defaulting to the process arguments.
    auditor_factory : callable, optional
        Builds the page auditor from the axe-core script; replaced in tests.

    Returns
    -------
    int
        Zero when the command succeeds and the site has no problem, one otherwise.
    """
    arguments = _parser().parse_args(argv)
    try:
        if arguments.command == "extract":
            extract_axe(arguments.tarball, arguments.output, sha256=arguments.sha256)
            print(f"axe-core: {AXE_MEMBER} matches its pinned SHA-256")
            return 0
        script = arguments.axe.read_text(encoding="utf-8")
        with auditor_factory(script) as (auditor, version), serve(arguments.site) as origin:
            print(f"accessibility: Chrome {version}, WCAG tags {', '.join(WCAG_TAGS)}")
            count, problems = audit_site(arguments.site, origin, auditor)
    except (AccessibilityError, OSError, tarfile.TarError) as error:
        print(f"accessibility: FAIL: {error}", file=sys.stderr)
        return 1
    for problem in problems:
        print(f"accessibility: {problem}", file=sys.stderr)
    if problems:
        print(
            f"accessibility: FAIL: {len(problems)} problem(s) on {count} page(s)", file=sys.stderr
        )
        return 1
    print(f"accessibility: PASS: {count} page(s), no violation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
