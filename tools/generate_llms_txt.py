# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — generate and verify docs/llms.txt from the documentation navigation
"""Generate (or verify) ``docs/llms.txt``, the llmstxt.org index of the documentation site.

The file starts with ``# <site_name>`` and a ``> <site_description>`` summary.
Then comes one ``##`` section per top-level ``nav`` group, with one line per page:
``- [Title](URL): description``. Top-level pages that belong to no group are
listed under ``## Documentation``.

- **Titles** come from ``nav``. A page listed without a title takes its H1, as
  MkDocs does.
- **URLs** are the page's directory URL: ``index.md`` becomes the site root and
  ``a/b.md`` becomes ``a/b/``. The private site names no ``site_url``, so the
  URLs are relative to the site root, where MkDocs serves this file: ``./`` and
  ``a/b/``. Should ``mkdocs.yml`` name a ``site_url``, it is normalised to one
  trailing slash and the URLs become absolute.
- **Descriptions** take the first prose paragraph after the page's H1, with its
  Markdown removed, cut at the first sentence end and capped at
  :data:`MAX_DESCRIPTION` characters. Prose here means not a heading, list, quote,
  table, code fence, admonition or HTML block. The output therefore depends only
  on the committed files.

**Refused:** a ``nav`` page that does not exist, a page under an excluded
directory, a page without an H1 or without a prose paragraph, and, while no
``site_url`` is named, a ``nav`` link to another site, which the private site
would otherwise list.

``mkdocs.yml`` is read with ``yaml.safe_load``, so no tag is ever constructed. A
configuration that needs a Python tag fails here, and says so.

``--update`` writes the file and ``--check`` fails when it is stale. MkDocs copies
``docs/llms.txt`` to the site root, and the ``**`` annotation of ``REUSE.toml``
covers it, so it carries no header and llmstxt.org's ``#`` first line holds.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
OUTPUT = Path("docs") / "llms.txt"
MAX_DESCRIPTION = 200
DEFAULT_SECTION = "Documentation"
EXCLUDED_DIRECTORIES = ("internal/", "_generated/")
"""Page directories the site does not publish; a ``nav`` entry into one is refused."""

_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
_FENCE = re.compile(r"^\s*(```|~~~)")
_NOT_PROSE = re.compile(r"^\s*(#|>|\||[-*+]\s|\d+[.)]\s|<|!!!|\?\?\?|!\[|\[!|---|\*\*\*|___)")
_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_REFERENCE_LINK = re.compile(r"\[([^\]]+)\]\[[^\]]*\]")
_CODE = re.compile(r"`([^`]*)`")
"""A code span; ``split`` puts its content at odd indexes, kept verbatim."""
_STAR_EMPHASIS = re.compile(r"(\*\*|\*)(\S(?:.*?\S)?)\1")
_UNDERSCORE_EMPHASIS = re.compile(r"(?<!\w)(__|_)(\S(?:.*?\S)?)\1(?!\w)")
"""Underscore emphasis never starts or ends inside a word, as in CommonMark."""
_TAG = re.compile(r"<[^>]+>")
_SENTENCE_END = re.compile(r"[.!?](?=\s|$)")


class LlmsTxtError(Exception):
    """The navigation or a page cannot produce a truthful ``llms.txt`` entry."""


@dataclass(frozen=True)
class Entry:
    """One listed page.

    Attributes
    ----------
    section : str
        The ``##`` section the page is listed under.
    title : str or None
        The page title from ``nav``; ``None`` when ``nav`` gives none.
    page : str
        The page path relative to the docs directory.
    """

    section: str
    title: str | None
    page: str


@dataclass(frozen=True)
class Page:
    """What one page contributes to its entry.

    Attributes
    ----------
    heading : str
        The H1, in plain text.
    description : str
        The first sentence of the first prose paragraph after the H1.
    """

    heading: str
    description: str


def load_config(path: Path) -> dict[str, Any]:
    """Read ``mkdocs.yml`` with ``yaml.safe_load``.

    Raises
    ------
    LlmsTxtError
        When the file is not a mapping or lacks ``site_name`` or ``nav``.
    """
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(config, dict):
        raise LlmsTxtError(f"{path}: not a YAML mapping")
    for key in ("site_name", "nav"):
        if not config.get(key):
            raise LlmsTxtError(f"{path}: {key} is missing")
    return config


def nav_entries(nav: list[Any], *, refuse_links: bool = False) -> Iterator[Entry]:
    """Yield every page of ``nav`` with its section.

    A link to another site is skipped, or refused when ``refuse_links`` is set.

    Raises
    ------
    LlmsTxtError
        When an item is neither a page path nor a one-key mapping, or is a refused
        link.
    """
    yield from _walk(nav, None, refuse_links)


def _walk(items: list[Any], section: str | None, refuse_links: bool) -> Iterator[Entry]:
    """Yield the pages of one ``nav`` level; ``section`` is the top-level group."""
    for item in items:
        title: str | None
        if isinstance(item, str):
            title, value = None, item
        elif isinstance(item, dict) and len(item) == 1:
            ((key, value),) = item.items()
            title = str(key)
        else:
            raise LlmsTxtError(f"nav item {item!r} is neither a page nor a one-key mapping")
        if isinstance(value, list):
            yield from _walk(value, section or title, refuse_links)
        elif not isinstance(value, str):
            raise LlmsTxtError(f"nav item {title!r} has no page path")
        elif "://" not in value:
            yield Entry(section or DEFAULT_SECTION, title, value)
        elif refuse_links:
            raise LlmsTxtError(f"nav links to another site without a site_url: {value}")


def page_url(site_url: str | None, page: str) -> str:
    """Return the directory URL MkDocs builds for ``page``.

    Without ``site_url`` the URL is relative to the site root, where ``llms.txt``
    is served; with one, it is absolute.
    """
    base = site_url.rstrip("/") + "/" if site_url else ""
    stem = page.removesuffix(".md")
    if stem == "index":
        return base or "./"
    return f"{base}{stem.removesuffix('/index')}/"


def read_page(text: str, *, page: str) -> Page:
    """Return the H1 and the first sentence of the first prose paragraph after it.

    Raises
    ------
    LlmsTxtError
        When the page has no H1 or no prose paragraph after it.
    """
    lines = _HTML_COMMENT.sub("", text).splitlines()
    start = next((index for index, line in enumerate(lines) if line.startswith("# ")), None)
    if start is None:
        raise LlmsTxtError(f"{page}: no H1")
    paragraph = _first_paragraph(lines[start + 1 :])
    if not paragraph:
        raise LlmsTxtError(f"{page}: no prose paragraph after the H1")
    heading = _plain(lines[start].removeprefix("# ").strip())
    return Page(heading, _first_sentence(_plain(paragraph)))


def _first_paragraph(lines: list[str]) -> str:
    """Return the first block of prose lines, skipping code fences and other blocks."""
    in_fence = False
    collected: list[str] = []
    for line in lines:
        if _FENCE.match(line):
            if collected:
                break
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if not line.strip():
            if collected:
                break
            continue
        if _NOT_PROSE.match(line) or (not collected and line.startswith("    ")):
            if collected:
                break
            continue
        collected.append(line.strip())
    return " ".join(collected)


def _plain(markdown: str) -> str:
    """Drop images and link targets, then emphasis and tags outside code; keep code verbatim."""
    unlinked = _REFERENCE_LINK.sub(r"\1", _LINK.sub(r"\1", _IMAGE.sub("", markdown)))
    pieces: list[str] = []
    for index, piece in enumerate(_CODE.split(unlinked)):
        if index % 2:
            pieces.append(piece)
            continue
        text = _STAR_EMPHASIS.sub(r"\2", piece)
        text = _UNDERSCORE_EMPHASIS.sub(r"\2", text)
        pieces.append(_TAG.sub("", text))
    return " ".join("".join(pieces).split())


def _first_sentence(text: str) -> str:
    """Cut ``text`` at its first sentence end, then at a word within the cap."""
    match = _SENTENCE_END.search(text)
    sentence = text[: match.end()] if match else text
    if len(sentence) <= MAX_DESCRIPTION:
        return sentence
    return sentence[: MAX_DESCRIPTION - 1].rsplit(" ", 1)[0].rstrip(",;:") + "…"


def render(root: Path) -> str:
    """Return the ``llms.txt`` text for the documentation under ``root``.

    Raises
    ------
    LlmsTxtError
        When ``mkdocs.yml`` or any listed page cannot produce an entry.
    """
    config = load_config(root / "mkdocs.yml")
    docs = root / str(config.get("docs_dir", "docs"))
    site_url = str(config["site_url"]) if config.get("site_url") else None
    sections: dict[str, list[str]] = {}
    for entry in nav_entries(config["nav"], refuse_links=site_url is None):
        if entry.page.startswith(EXCLUDED_DIRECTORIES):
            raise LlmsTxtError(f"{entry.page}: nav lists a page the site excludes")
        path = docs / entry.page
        if not path.is_file():
            raise LlmsTxtError(f"{entry.page}: nav lists a page that does not exist")
        page = read_page(path.read_text(encoding="utf-8"), page=entry.page)
        url = page_url(site_url, entry.page)
        line = f"- [{entry.title or page.heading}]({url}): {page.description}"
        sections.setdefault(entry.section, []).append(line)
    out = [f"# {config['site_name']}", ""]
    if config.get("site_description"):
        out += [f"> {config['site_description']}", ""]
    for name, lines in sections.items():
        out += [f"## {name}", "", *lines, ""]
    return "\n".join(out)


def main(argv: list[str] | None = None, root: Path = REPO_ROOT) -> int:
    """Run in ``--update`` or ``--check`` mode and return a shell status."""
    parser = argparse.ArgumentParser(description="Generate or verify docs/llms.txt.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--update", action="store_true", help="Write docs/llms.txt.")
    group.add_argument("--check", action="store_true", help="Fail if docs/llms.txt is stale.")
    arguments = parser.parse_args(argv)
    target = root / OUTPUT
    try:
        expected = render(root)
    except (LlmsTxtError, OSError, yaml.YAMLError) as error:
        print(f"llms.txt: FAIL: {error}", file=sys.stderr)
        return 1
    if arguments.update:
        target.write_text(expected, encoding="utf-8")
        print(f"llms.txt: wrote {OUTPUT.as_posix()}, {expected.count(chr(10) + '- [')} pages")
        return 0
    current = target.read_text(encoding="utf-8") if target.is_file() else None
    if current != expected:
        print(
            f"llms.txt: {OUTPUT.as_posix()} is stale; "
            "run python tools/generate_llms_txt.py --update",
            file=sys.stderr,
        )
        return 1
    print(f"llms.txt: {OUTPUT.as_posix()} is current")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
