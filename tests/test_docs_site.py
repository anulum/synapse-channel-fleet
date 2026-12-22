# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the documentation site lists every page and names no URL
"""Hold ``mkdocs.yml`` and ``docs.yml`` to the private, strict documentation site.

Every page under ``docs/`` (``internal/`` aside) is in the navigation and every
navigation entry exists. The configuration names no public or repository URL,
loads no web fonts and builds strictly. The workflow rebuilds on every input of
the build and installs only the hash-locked documentation profile. The checks
are applied to small synthetic inputs as well, so each refusal is shown to fire.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
FORBIDDEN_KEYS = ("site_url", "repo_url", "repo_name", "edit_uri")
BUILD_INPUTS = (
    "docs/**",
    "mkdocs.yml",
    ".github/workflows/docs.yml",
    ".github/requirements/requirements-docs.txt",
    "tools/check_docs_accessibility.py",
)


def _load(path: Path) -> dict[str, Any]:
    loaded: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
    return loaded


def _nav_pages(entries: list[Any]) -> list[str]:
    """Return every page path named by a navigation tree, in order."""
    pages: list[str] = []
    for entry in entries:
        value = next(iter(entry.values())) if isinstance(entry, dict) else entry
        if isinstance(value, list):
            pages.extend(_nav_pages(value))
        else:
            pages.append(str(value))
    return pages


def _nav_problems(config: dict[str, Any], docs: Path) -> list[str]:
    """Return pages left out of the navigation and navigation entries with no page."""
    listed = _nav_pages(config.get("nav", []))
    present = sorted(
        path.relative_to(docs).as_posix()
        for path in docs.rglob("*.md")
        if path.relative_to(docs).parts[0] != "internal"
    )
    problems = [f"not in nav: {page}" for page in present if page not in listed]
    problems += [f"no such page: {page}" for page in listed if page not in present]
    problems += [f"listed twice: {page}" for page in sorted(set(listed)) if listed.count(page) > 1]
    return problems


def _privacy_problems(config: dict[str, Any]) -> list[str]:
    """Return the settings that would leak a URL, load fonts or relax the build."""
    problems = [f"forbidden key: {key}" for key in FORBIDDEN_KEYS if key in config]
    if config.get("theme", {}).get("font") is not False:
        problems.append("theme.font must be false")
    if config.get("strict") is not True:
        problems.append("strict must be true")
    excluded = str(config.get("exclude_docs", "")).split()
    problems += [
        f"exclude_docs lacks {item}" for item in ("internal/", "*.license") if item not in excluded
    ]
    return problems


def test_every_page_is_in_the_navigation_and_every_entry_exists() -> None:
    assert _nav_problems(_load(ROOT / "mkdocs.yml"), DOCS) == []


def test_the_site_names_no_url_loads_no_fonts_and_builds_strictly() -> None:
    assert _privacy_problems(_load(ROOT / "mkdocs.yml")) == []


def test_a_page_left_out_of_the_navigation_is_reported(tmp_path: Path) -> None:
    (tmp_path / "internal").mkdir()
    for name in ("index.md", "extra.md", "internal/notes.md"):
        (tmp_path / name).write_text("# page\n", encoding="utf-8")
    config = {"nav": [{"Home": "index.md"}, {"Section": ["gone.md", "index.md"]}]}
    assert _nav_problems(config, tmp_path) == [
        "not in nav: extra.md",
        "no such page: gone.md",
        "listed twice: index.md",
    ]


@pytest.mark.parametrize("key", FORBIDDEN_KEYS)
def test_a_url_key_is_refused(key: str) -> None:
    config = {
        key: "https://example.invalid/",
        "theme": {"name": "material", "font": False},
        "strict": True,
        "exclude_docs": "internal/\n*.license\n",
    }
    assert _privacy_problems(config) == [f"forbidden key: {key}"]


def test_fonts_a_relaxed_build_and_missing_exclusions_are_refused() -> None:
    assert _privacy_problems({"theme": {"name": "material"}}) == [
        "theme.font must be false",
        "strict must be true",
        "exclude_docs lacks internal/",
        "exclude_docs lacks *.license",
    ]


def test_the_workflow_rebuilds_on_every_build_input_and_installs_only_the_lock() -> None:
    text = (ROOT / ".github" / "workflows" / "docs.yml").read_text(encoding="utf-8")
    # PyYAML reads the bare key ``on`` as the boolean true.
    workflow: dict[object, Any] = yaml.safe_load(text)
    triggers = workflow[True]
    for event in ("push", "pull_request"):
        assert tuple(triggers[event]["paths"]) == BUILD_INPUTS, event
    assert triggers["push"]["branches"] == ["main"]
    assert set(workflow["jobs"]) == {"site", "deploy"}
    job = workflow["jobs"]["site"]
    runs = "\n".join(str(step.get("run", "")) for step in job["steps"])
    assert "--require-hashes -r .github/requirements/requirements-docs.txt" in runs
    assert 'mkdocs build --strict --site-dir "${RUNNER_TEMP}/fleet-site"' in runs
    assert "python tools/check_docs_accessibility.py audit" in runs
    assert "gh-deploy" not in runs and "playwright install" not in runs
    # Only the audited site is kept for Pages: the upload is the last step of the build.
    assert str(job["steps"][-1]["uses"]).startswith("actions/upload-pages-artifact@")
    deploy = workflow["jobs"]["deploy"]
    assert deploy["needs"] == "site"
    assert [str(step["uses"]).split("@")[0] for step in deploy["steps"]] == [
        "step-security/harden-runner",
        "actions/deploy-pages",
    ]


def test_the_lock_pins_the_inputs_of_the_build() -> None:
    requirements = ROOT / ".github" / "requirements"
    pins = [
        line
        for line in (requirements / "requirements-docs.in").read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    ]
    assert pins == ["mkdocs==1.6.1", "mkdocs-material==9.8.2", "playwright==1.66.0"]
    lock = (requirements / "requirements-docs.txt").read_text(encoding="utf-8")
    for pin in pins:
        assert f"\n{pin} \\\n    --hash=sha256:" in lock, pin
