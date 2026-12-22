# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — docs/llms.txt is generated from nav and the pages, and kept current
"""Hold ``tools/generate_llms_txt.py`` to its URL, title, description and refusal rules.

Synthetic ``mkdocs.yml`` trees exercise flat and grouped navigation, untitled
pages, the relative URLs of a site without ``site_url`` and the absolute URLs of a
site with one, the description extraction and every refusal. The committed
``docs/llms.txt`` must equal what the tool renders from the repository, list every
page of the navigation, and link only inside the site.
"""

from __future__ import annotations

import re
import runpy
import sys
from pathlib import Path

import pytest
import yaml
from tools import generate_llms_txt as tool
from tools.generate_llms_txt import Entry, LlmsTxtError, nav_entries, page_url, read_page

ROOT = Path(__file__).resolve().parents[1]


def _site(tmp_path: Path, config: str, pages: dict[str, str]) -> Path:
    (tmp_path / "mkdocs.yml").write_text(config, encoding="utf-8")
    for name, text in pages.items():
        path = tmp_path / "docs" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


CONFIG = (
    "site_name: Demo\n"
    "site_description: A demo site\n"
    "nav:\n"
    "  - Home: index.md\n"
    "  - guide.md\n"
    "  - Reference:\n"
    "    - API: ref/index.md\n"
    "    - Deeper:\n"
    "      - ref/wire.md\n"
)
PAGES = {
    "index.md": "<!--\nheader\n-->\n\n# Home\n\nThe home page. More text.\n",
    "guide.md": "# The `demo` guide\n\nA guide to the demo.\n",
    "ref/index.md": "# API\n\nThe API reference.\n",
    "ref/wire.md": "# Wire *format*\n\nThe wire format.\n",
}


@pytest.mark.parametrize(
    ("site_url", "page", "url"),
    [
        (None, "index.md", "./"),
        (None, "foo.md", "foo/"),
        (None, "a/b.md", "a/b/"),
        (None, "a/index.md", "a/"),
        ("", "index.md", "./"),
        ("https://h.invalid/s", "index.md", "https://h.invalid/s/"),
        ("https://h.invalid/s/", "index.md", "https://h.invalid/s/"),
        ("https://h.invalid/s", "foo.md", "https://h.invalid/s/foo/"),
        ("https://h.invalid/s//", "a/b.md", "https://h.invalid/s/a/b/"),
        ("https://h.invalid/s", "a/index.md", "https://h.invalid/s/a/"),
    ],
)
def test_page_urls_are_directory_urls_relative_without_a_site_url(
    site_url: str | None, page: str, url: str
) -> None:
    assert page_url(site_url, page) == url


def test_nav_entries_flatten_groups_under_the_top_level_title_and_skip_links() -> None:
    nav = [
        {"Home": "index.md"},
        "guide.md",
        {"External": "https://example.invalid/x"},
        {"Reference": [{"API": "ref/index.md"}, {"Deeper": ["ref/wire.md"]}]},
    ]
    assert list(nav_entries(nav)) == [
        Entry("Documentation", "Home", "index.md"),
        Entry("Documentation", None, "guide.md"),
        Entry("Reference", "API", "ref/index.md"),
        Entry("Reference", None, "ref/wire.md"),
    ]


def test_a_link_to_another_site_is_refused_when_asked() -> None:
    nav = [{"Home": "index.md"}, {"Group": [{"External": "https://example.invalid/x"}]}]
    with pytest.raises(LlmsTxtError, match="another site without a site_url"):
        list(nav_entries(nav, refuse_links=True))


@pytest.mark.parametrize(
    "nav",
    [[["nested.md"]], [{"A": "a.md", "B": "b.md"}], [{"A": None}], [{"A": 3}]],
    ids=["list-item", "two-keys", "no-path", "number"],
)
def test_a_malformed_nav_item_is_refused(nav: list[object]) -> None:
    with pytest.raises(LlmsTxtError):
        list(nav_entries(nav))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("# T\n\nOne. Two.\n", "One."),
        ("# T\n\n## Sub\n\n- item\n\n| a |\n\n> quote\n\nProse here\n", "Prose here"),
        ("# T\n\n```python\nx = 1\n```\n\nAfter code.\n", "After code."),
        ("# T\n\n    indented code\n\nAfter indent.\n", "After indent."),
        ("# T\n\nLine one\nline two.\n- a list ends it\n", "Line one line two."),
        ("# T\n\nStops here\n```\ncode\n```\n", "Stops here"),
        ("# T\n\n!!! note\n\n<div>x</div>\n\n![badge](a.png)\n\nA ![i](b.png) text.\n", "A text."),
        ("# T\n\nSee [the page](p.md) and [ref][r]. End.\n", "See the page and ref."),
        (
            "# T\n\nRun `XDG_STATE_HOME/x_y` **now** and *soon*.\n",
            "Run XDG_STATE_HOME/x_y now and soon.",
        ),
        (
            "# T\n\nA _word_ and snake_case_name, <b>bold</b>.\n",
            "A word and snake_case_name, bold.",
        ),
        ("# T\n\nWhat? Rest.\n", "What?"),
        ("# T\n\nNo end at all\n", "No end at all"),
        ("<!--\n# not a heading\n-->\n# T\n\nAfter the comment.\n", "After the comment."),
    ],
    ids=[
        "first-sentence",
        "skips-blocks",
        "skips-fence",
        "skips-indented-code",
        "joins-lines-stops-at-list",
        "stops-at-fence",
        "skips-admonition-html-image",
        "links",
        "code-verbatim-emphasis",
        "underscores-tags",
        "question",
        "no-sentence-end",
        "html-comment-header",
    ],
)
def test_the_description_is_the_first_prose_sentence_in_plain_text(
    text: str, expected: str
) -> None:
    assert read_page(text, page="p.md").description == expected


def test_the_heading_is_the_h1_in_plain_text() -> None:
    page = read_page("# The `x_y` **bold** [link](a.md) title\n\nText.\n", page="p.md")
    assert page.heading == "The x_y bold link title"


def test_a_long_sentence_is_cut_at_a_word_with_an_ellipsis() -> None:
    sentence = "word, " * 60 + "end."
    result = read_page(f"# T\n\n{sentence}\n", page="p.md").description
    assert len(result) <= tool.MAX_DESCRIPTION
    assert result.endswith("word…")


@pytest.mark.parametrize(
    ("text", "message"),
    [("No heading.\n", "no H1"), ("# T\n\n- only a list\n\n## Sub\n", "no prose paragraph")],
)
def test_a_page_without_an_h1_or_prose_is_refused(text: str, message: str) -> None:
    with pytest.raises(LlmsTxtError, match=message):
        read_page(text, page="p.md")


def test_render_writes_sections_relative_urls_h1_titles_and_descriptions(tmp_path: Path) -> None:
    root = _site(tmp_path, CONFIG, PAGES)
    assert tool.render(root) == (
        "# Demo\n\n"
        "> A demo site\n\n"
        "## Documentation\n\n"
        "- [Home](./): The home page.\n"
        "- [The demo guide](guide/): A guide to the demo.\n\n"
        "## Reference\n\n"
        "- [API](ref/): The API reference.\n"
        "- [Wire format](ref/wire/): The wire format.\n"
    )


def test_render_makes_urls_absolute_and_skips_links_under_a_site_url(tmp_path: Path) -> None:
    config = (
        "site_name: D\nsite_url: https://e.invalid/d\nnav:\n"
        "  - index.md\n  - Elsewhere: https://example.invalid/x\n"
    )
    root = _site(tmp_path, config, {"index.md": "# Start\n\nHello.\n"})
    assert tool.render(root) == (
        "# D\n\n## Documentation\n\n- [Start](https://e.invalid/d/): Hello.\n"
    )


def test_render_honours_docs_dir_and_omits_a_missing_summary(tmp_path: Path) -> None:
    config = "site_name: D\ndocs_dir: pages\nnav:\n  - index.md\n"
    (tmp_path / "pages").mkdir()
    (tmp_path / "pages" / "index.md").write_text("# D\n\nHello.\n", encoding="utf-8")
    (tmp_path / "mkdocs.yml").write_text(config, encoding="utf-8")
    assert tool.render(tmp_path) == "# D\n\n## Documentation\n\n- [D](./): Hello.\n"


@pytest.mark.parametrize(
    ("config", "pages", "message"),
    [
        (CONFIG, {**PAGES, "guide.md": None}, "does not exist"),
        (
            "site_name: D\nnav:\n  - Secret: internal/x.md\n",
            {"internal/x.md": "# X\n\nHidden.\n"},
            "excludes",
        ),
        (
            "site_name: D\nnav:\n  - _generated/x.md\n",
            {"_generated/x.md": "# X\n\nMade.\n"},
            "excludes",
        ),
        (
            "site_name: D\nnav:\n  - index.md\n  - Out: https://example.invalid/x\n",
            {"index.md": "# D\n\nHello.\n"},
            "another site without a site_url",
        ),
        ("- a list\n", {}, "not a YAML mapping"),
        ("nav:\n  - index.md\n", {}, "site_name is missing"),
        ("site_name: D\n", {}, "nav is missing"),
    ],
    ids=[
        "missing-page",
        "internal-page",
        "generated-page",
        "external-link",
        "not-a-mapping",
        "no-site-name",
        "no-nav",
    ],
)
def test_render_refuses_what_would_list_a_false_entry(
    tmp_path: Path, config: str, pages: dict[str, str | None], message: str
) -> None:
    root = _site(tmp_path, config, {k: v for k, v in pages.items() if v is not None})
    with pytest.raises(LlmsTxtError, match=message):
        tool.render(root)


def test_update_then_check_then_stale(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _site(tmp_path, CONFIG, PAGES)
    assert tool.main(["--check"], root=root) == 1
    assert "is stale" in capsys.readouterr().err
    assert tool.main(["--update"], root=root) == 0
    assert "4 pages" in capsys.readouterr().out
    assert tool.main(["--check"], root=root) == 0
    assert "is current" in capsys.readouterr().out
    (root / "docs" / "guide.md").write_text("# Guide\n\nChanged.\n", encoding="utf-8")
    assert tool.main(["--check"], root=root) == 1


@pytest.mark.parametrize("config", ["site_name: [unclosed\n", "site_name: D\nnav:\n  - gone.md\n"])
def test_a_render_error_fails_without_writing(
    tmp_path: Path, config: str, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "mkdocs.yml").write_text(config, encoding="utf-8")
    assert tool.main(["--update"], root=tmp_path) == 1
    assert "llms.txt: FAIL:" in capsys.readouterr().err
    assert not (tmp_path / "docs" / "llms.txt").exists()


def test_exactly_one_mode_is_required() -> None:
    with pytest.raises(SystemExit) as raised:
        tool.main([])
    assert raised.value.code == 2


def test_the_committed_file_is_current(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["generate_llms_txt.py", "--check"])
    with pytest.raises(SystemExit) as raised:
        runpy.run_path(str(ROOT / "tools" / "generate_llms_txt.py"), run_name="__main__")
    assert raised.value.code == 0


def test_the_committed_file_lists_every_nav_page_by_a_link_inside_the_site() -> None:
    text = (ROOT / "docs" / "llms.txt").read_text(encoding="utf-8")
    assert text.startswith("# SYNAPSE CHANNEL Fleet\n\n> ")
    config = yaml.safe_load((ROOT / "mkdocs.yml").read_text(encoding="utf-8"))
    site = config["site_url"]
    pages = [entry.page for entry in nav_entries(config["nav"], refuse_links=True)]
    sections = [line for line in text.splitlines() if line.startswith("## ")]
    links = [line.split("](", 1)[1].split(")", 1)[0] for line in text.splitlines() if "](" in line]
    groups = [
        next(iter(item))
        for item in config["nav"]
        if isinstance(item, dict) and isinstance(next(iter(item.values())), list)
    ]
    assert sections == ["## Documentation", *(f"## {group}" for group in groups)]
    assert links == [page_url(site, page) for page in pages]
    for link in links:
        assert link.startswith(site)
        page = link.removeprefix(site)
        target = ROOT / "docs" / (page.rstrip("/") + ".md" if page else "index.md")
        assert target.is_file() or (ROOT / "docs" / page / "index.md").is_file(), link


@pytest.mark.parametrize(
    ("path", "runs"),
    [
        ("mkdocs.yml", True),
        ("docs/index.md", True),
        ("docs/journals/recovery.md", True),
        ("docs/llms.txt", True),
        ("tools/generate_llms_txt.py", True),
        ("docs/assets/anulum_logo.png", False),
        ("src/synapse_fleet/__init__.py", False),
    ],
)
def test_the_pre_commit_hook_checks_the_file_whenever_an_input_changes(
    path: str, runs: bool
) -> None:
    config = yaml.safe_load((ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8"))
    hooks = [hook for repo in config["repos"] for hook in repo["hooks"]]
    (hook,) = [hook for hook in hooks if hook["id"] == "llms-txt"]
    assert hook["entry"].endswith("tools/generate_llms_txt.py --check")
    assert hook.get("stages", config.get("default_stages")) == ["pre-commit"]
    assert hook["pass_filenames"] is False
    assert bool(re.search(hook["files"], path)) is runs
