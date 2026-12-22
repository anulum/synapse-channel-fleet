# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the documentation accessibility audit refuses every failure it can see
"""Hold ``tools/check_docs_accessibility.py`` to its extraction and audit rules.

The axe-core tarballs are built here, so the member, link and digest cases are
exact. Pages are served by the real loopback server. The browser is replaced by
a small fake of the Playwright calls the tool makes; the live Chrome run happens
in the ``docs.yml`` workflow.
"""

from __future__ import annotations

import hashlib
import io
import subprocess
import sys
import tarfile
import urllib.request
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from tools import check_docs_accessibility as TOOL

from hang_guard import HANG_GUARD_SECONDS

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = b"window.axe = {};\n"
SCRIPT_SHA256 = hashlib.sha256(SCRIPT).hexdigest()


def _tarball(path: Path, members: list[tuple[str, bytes | None]]) -> Path:
    """Write a gzip tarball; a ``None`` payload makes the member a symbolic link."""
    with tarfile.open(path, mode="w:gz") as archive:
        for name, payload in members:
            info = tarfile.TarInfo(name)
            if payload is None:
                info.type = tarfile.SYMTYPE
                info.linkname = "elsewhere.js"
                archive.addfile(info)
            else:
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
    return path


def _site(root: Path) -> Path:
    site = root / "site"
    (site / "maintenance").mkdir(parents=True)
    (site / "index.html").write_text("<html lang=en><title>Home</title></html>", encoding="utf-8")
    (site / "404.html").write_text("<html lang=en><title>404</title></html>", encoding="utf-8")
    (site / "maintenance" / "index.html").write_text("<html lang=en></html>", encoding="utf-8")
    (site / "style.css").write_text("body {}", encoding="utf-8")
    return site


def test_the_audit_runs_exactly_the_normative_wcag_2_2_aa_tags() -> None:
    assert TOOL.WCAG_TAGS == ("wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa")


def test_the_script_is_extracted_when_its_digest_matches(tmp_path: Path) -> None:
    tarball = _tarball(
        tmp_path / "axe.tgz", [("package/package.json", b"{}"), (TOOL.AXE_MEMBER, SCRIPT)]
    )
    output = tmp_path / "axe.min.js"
    TOOL.extract_axe(tarball, output, sha256=SCRIPT_SHA256)
    assert output.read_bytes() == SCRIPT
    assert output.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    ("members", "message"),
    [
        ([("package/other.js", SCRIPT)], "not one regular file"),
        ([(TOOL.AXE_MEMBER, SCRIPT), (TOOL.AXE_MEMBER, SCRIPT)], "not one regular file"),
        ([(TOOL.AXE_MEMBER, None)], "not one regular file"),
        ([(TOOL.AXE_MEMBER, b"tampered")], "is not the pinned"),
    ],
    ids=["missing", "twice", "link", "digest"],
)
def test_an_unexpected_tarball_is_refused(
    tmp_path: Path, members: list[tuple[str, bytes | None]], message: str
) -> None:
    tarball = _tarball(tmp_path / "axe.tgz", members)
    with pytest.raises(TOOL.AccessibilityError, match=message):
        TOOL.extract_axe(tarball, tmp_path / "axe.min.js", sha256=SCRIPT_SHA256)
    assert not (tmp_path / "axe.min.js").exists()


def test_an_oversized_script_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(TOOL, "MAX_AXE_BYTES", len(SCRIPT) - 1)
    tarball = _tarball(tmp_path / "axe.tgz", [(TOOL.AXE_MEMBER, SCRIPT)])
    with pytest.raises(TOOL.AccessibilityError, match="is larger than"):
        TOOL.extract_axe(tarball, tmp_path / "axe.min.js", sha256=SCRIPT_SHA256)


def test_an_unreadable_member_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tarball = _tarball(tmp_path / "axe.tgz", [(TOOL.AXE_MEMBER, SCRIPT)])
    monkeypatch.setattr(tarfile.TarFile, "extractfile", lambda self, member: None)
    with pytest.raises(TOOL.AccessibilityError, match="cannot be read"):
        TOOL.extract_axe(tarball, tmp_path / "axe.min.js", sha256=SCRIPT_SHA256)


def test_an_existing_output_is_never_overwritten(tmp_path: Path) -> None:
    tarball = _tarball(tmp_path / "axe.tgz", [(TOOL.AXE_MEMBER, SCRIPT)])
    output = tmp_path / "axe.min.js"
    output.write_bytes(b"kept")
    with pytest.raises(FileExistsError):
        TOOL.extract_axe(tarball, output, sha256=SCRIPT_SHA256)
    assert output.read_bytes() == b"kept"


def test_every_html_page_is_found_and_an_empty_site_is_refused(tmp_path: Path) -> None:
    assert TOOL.site_pages(_site(tmp_path)) == ["/", "/404.html", "/maintenance/"]
    (tmp_path / "empty").mkdir()
    with pytest.raises(TOOL.AccessibilityError, match="has no HTML page"):
        TOOL.site_pages(tmp_path / "empty")


def test_the_site_is_served_on_loopback_only_while_in_use(tmp_path: Path) -> None:
    with TOOL.serve(_site(tmp_path)) as origin:
        assert origin.startswith("http://127.0.0.1:")
        with urllib.request.urlopen(
            origin + "/maintenance/", timeout=HANG_GUARD_SECONDS
        ) as response:
            assert response.status == 200
    with pytest.raises(OSError):
        urllib.request.urlopen(origin + "/", timeout=5)


def test_each_kind_of_page_problem_is_reported() -> None:
    origin = "http://127.0.0.1:8000"
    result = TOOL.PageResult(
        status=404,
        violations=[TOOL.Violation("image-alt", "critical", ("img.logo", "img.icon"))],
        page_errors=["ReferenceError: x"],
        requests=[
            origin + "/assets/style.css",
            "data:image/svg+xml,<svg/>",
            "https://fonts.example.invalid/a.woff2",
        ],
    )
    assert TOOL.page_problems("/", origin, result) == [
        "/: HTTP status 404",
        "/: page error: ReferenceError: x",
        "/: request outside the local site: https://fonts.example.invalid/a.woff2",
        "/: image-alt (critical): img.logo, img.icon",
    ]
    assert TOOL.page_problems("/", origin, TOOL.PageResult(status=0)) == ["/: HTTP status 0"]
    assert TOOL.page_problems("/", origin, TOOL.PageResult(status=304)) == []


def test_every_page_is_audited(tmp_path: Path) -> None:
    seen: list[str] = []

    def auditor(url: str) -> TOOL.PageResult:
        seen.append(url)
        return TOOL.PageResult(status=200, requests=[url])

    count, problems = TOOL.audit_site(_site(tmp_path), "http://127.0.0.1:9", auditor)
    assert (count, problems) == (3, [])
    assert seen == [
        "http://127.0.0.1:9/",
        "http://127.0.0.1:9/404.html",
        "http://127.0.0.1:9/maintenance/",
    ]


class _FakePage:
    """The Playwright page calls the auditor makes."""

    def __init__(self, response: object, evaluated: object) -> None:
        self.handlers: dict[str, Callable[[Any], None]] = {}
        self.routes: dict[str, Callable[[Any], None]] = {}
        self.response = response
        self.evaluated = evaluated
        self.script = ""
        self.arguments: object = None
        self.closed = False

    def on(self, event: str, handler: Callable[[Any], None]) -> None:
        self.handlers[event] = handler

    def route(self, pattern: str, handler: Callable[[Any], None]) -> None:
        self.routes[pattern] = handler

    def goto(self, url: str, wait_until: str) -> object:
        assert wait_until == "load"
        self.handlers["request"](SimpleNamespace(url=url))
        self.handlers["pageerror"](RuntimeError("boom"))
        return self.response

    def add_script_tag(self, content: str) -> None:
        self.script = content

    def evaluate(self, expression: str, arguments: object) -> object:
        assert "axe.run" in expression
        self.arguments = arguments
        return self.evaluated

    def close(self) -> None:
        self.closed = True


def _fake_playwright(pages: list[_FakePage], launches: list[dict[str, object]]) -> Any:
    browser = SimpleNamespace(version="158.0.1", closed=False)

    def new_page() -> _FakePage:
        return pages.pop(0)

    def close() -> None:
        browser.closed = True

    browser.new_page = new_page
    browser.close = close

    def launch(**options: object) -> object:
        launches.append(options)
        return browser

    @contextmanager
    def sync_playwright() -> Iterator[object]:
        yield SimpleNamespace(chromium=SimpleNamespace(launch=launch))

    return SimpleNamespace(sync_playwright=sync_playwright, browser=browser)


def test_the_chrome_auditor_uses_the_installed_chrome_and_reads_axe_results() -> None:
    violations = [
        {"id": "color-contrast", "impact": "serious", "targets": ["a.nav"]},
        {"id": "region", "impact": None},
    ]
    first = _FakePage(SimpleNamespace(status=200), violations)
    second = _FakePage(None, [])
    launches: list[dict[str, object]] = []
    fake = _fake_playwright([first, second], launches)
    with TOOL.chrome_auditor("axe-script", loader=lambda name: fake) as (auditor, version):
        result = auditor("http://127.0.0.1:1/")
        missing = auditor("http://127.0.0.1:1/gone/")
    assert launches == [{"channel": "chrome", "headless": True}]
    assert version == "158.0.1" and fake.browser.closed
    assert (first.script, first.arguments, first.closed) == (
        "axe-script",
        list(TOOL.WCAG_TAGS),
        True,
    )
    assert result.status == 200
    assert result.requests == ["http://127.0.0.1:1/"]
    assert result.page_errors == ["boom"]
    assert result.violations == [
        TOOL.Violation("color-contrast", "serious", ("a.nav",)),
        TOOL.Violation("region", "unknown", ()),
    ]
    assert missing.status == 0 and second.closed

    decisions: list[tuple[str, str]] = []

    def route(url: str) -> object:
        return SimpleNamespace(
            request=SimpleNamespace(url=url),
            abort=lambda: decisions.append((url, "abort")),
            continue_=lambda: decisions.append((url, "continue")),
        )

    for url in ("http://127.0.0.1:1/assets/a.css", "data:,x", "https://cdn.example.invalid/f.js"):
        first.routes["**/*"](route(url))
    assert decisions == [
        ("http://127.0.0.1:1/assets/a.css", "continue"),
        ("data:,x", "continue"),
        ("https://cdn.example.invalid/f.js", "abort"),
    ]


@pytest.mark.parametrize(
    ("evaluated", "message"),
    [({"violations": []}, "no violation list"), (["not a mapping"], "malformed violation")],
    ids=["not-a-list", "not-a-mapping"],
)
def test_a_malformed_axe_answer_is_refused(evaluated: object, message: str) -> None:
    page = _FakePage(SimpleNamespace(status=200), evaluated)
    fake = _fake_playwright([page], [])
    with (
        pytest.raises(TOOL.AccessibilityError, match=message),
        TOOL.chrome_auditor("axe-script", loader=lambda name: fake) as (auditor, _version),
    ):
        auditor("http://127.0.0.1:1/")
    assert page.closed and fake.browser.closed


def _factory(results: dict[str, TOOL.PageResult]) -> Callable[[str], Any]:
    @contextmanager
    def factory(script: str) -> Iterator[tuple[TOOL.PageAuditor, str]]:
        assert script == SCRIPT.decode()

        def auditor(url: str) -> TOOL.PageResult:
            return results.get(url.split(":", 2)[2].split("/", 1)[1], TOOL.PageResult(status=200))

        yield auditor, "158.0.1"

    return factory


def test_main_extracts_and_audits(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    tarball = _tarball(tmp_path / "axe.tgz", [(TOOL.AXE_MEMBER, SCRIPT)])
    axe = tmp_path / "axe.min.js"
    extract = [
        "extract",
        "--tarball",
        str(tarball),
        "--output",
        str(axe),
        "--sha256",
        SCRIPT_SHA256,
    ]
    assert TOOL.main(extract) == 0
    site = _site(tmp_path)
    audit = ["audit", "--site", str(site), "--axe", str(axe)]
    assert TOOL.main(audit, auditor_factory=_factory({})) == 0
    out = capsys.readouterr().out
    assert "Chrome 158.0.1" in out and "PASS: 3 page(s), no violation" in out

    failing = {"maintenance/": TOOL.PageResult(status=500)}
    assert TOOL.main(audit, auditor_factory=_factory(failing)) == 1
    err = capsys.readouterr().err
    assert "/maintenance/: HTTP status 500" in err and "FAIL: 1 problem(s) on 3 page(s)" in err


def test_main_reports_a_refusal(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    tarball = _tarball(tmp_path / "axe.tgz", [(TOOL.AXE_MEMBER, b"tampered")])
    extract = ["extract", "--tarball", str(tarball), "--output", str(tmp_path / "axe.js")]
    assert TOOL.main([*extract, "--sha256", SCRIPT_SHA256]) == 1
    assert "is not the pinned" in capsys.readouterr().err
    (tmp_path / "axe.min.js").write_bytes(SCRIPT)
    (tmp_path / "empty").mkdir()
    audit = ["audit", "--site", str(tmp_path / "empty"), "--axe", str(tmp_path / "axe.min.js")]
    assert TOOL.main(audit, auditor_factory=_factory({})) == 1
    assert "has no HTML page" in capsys.readouterr().err


def test_the_script_runs_as_a_command(tmp_path: Path) -> None:
    command = [sys.executable, str(ROOT / "tools" / "check_docs_accessibility.py"), "extract"]
    arguments = ["--tarball", str(tmp_path / "absent.tgz"), "--output", str(tmp_path / "axe.js")]
    done = subprocess.run(
        [*command, *arguments, "--sha256", SCRIPT_SHA256],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 1 and "FAIL" in done.stderr
