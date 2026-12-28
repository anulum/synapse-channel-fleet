# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — commands and options that the pages name
"""Hold every command on a page against the program, and every option against the pages.

A page that names a command or an option which does not exist sends its reader to
a usage error, and an option that no page names is found by nobody. The program is
asked for its own help, so these tests read what an operator reads.
"""

from __future__ import annotations

import contextlib
import io
import re
import shlex
from collections.abc import Iterator
from functools import cache
from pathlib import Path

import pytest

from synapse_fleet.cli import main

ROOT = Path(__file__).resolve().parents[1]
_RUN = re.compile(r"^\$? ?(?:[A-Z_]+=\S+ )*(?:sudo |env |exec )?(synapse-fleet .*)$")
_QUOTED = re.compile(r"(``?)(synapse-fleet [^`]{2,200}?)\1")
_OPTION = re.compile(r"(?<![\w-])--[a-z][\w-]*")
_LISTED = re.compile(r"^  (?:-\w, )?(--[a-z][\w-]*)", re.M)
_END = frozenset({"|", "&&", ";", "||", ">", ">>", "<", "2>&1", "&", "\\"})
_ROW = re.compile(r"^\| `(?P<command>[a-z -]+)` \| `(?P<option>--[\w-]+)` \| (?P<default>[^|]+) \|")


@cache
def _help(path: tuple[str, ...]) -> str:
    """Return what the program prints for ``--help`` below one command."""
    shown = io.StringIO()
    with contextlib.redirect_stdout(shown), pytest.raises(SystemExit) as ended:
        main([*path, "--help"])
    assert ended.value.code == 0, path
    return shown.getvalue()


def _subcommands(path: tuple[str, ...]) -> frozenset[str]:
    """Return the names that stand in braces where the help lists the commands."""
    found = re.search(r"^positional arguments:\n  \{([a-z,-]+)\}", _help(path), re.M)
    return frozenset(found[1].split(",")) if found else frozenset()


def _commands(path: tuple[str, ...] = ()) -> Iterator[tuple[str, ...]]:
    """Yield every command that has no commands below it."""
    below = _subcommands(path)
    if not below:
        yield path
    for name in sorted(below):
        yield from _commands((*path, name))


def _wrong(text: str) -> str:
    """Name the first word of a command that the program does not know, or nothing."""
    try:
        words = shlex.split(text, comments=True)[1:]
    except ValueError:
        return ""
    path: tuple[str, ...] = ()
    for word in words:
        if word in _END:
            break
        if word.startswith("--"):
            option = word.split("=")[0].rstrip(".,;:)]")
            if option not in _LISTED.findall(_help(path)):
                return option
        elif names := _subcommands(path):
            name = word.rstrip(".,;:)")
            if name not in names:
                return name if re.fullmatch(r"[a-z][a-z-]*", name) else ""
            path = (*path, name)
    return ""


def _pages() -> dict[str, str]:
    """Return the text of every page except the history of releases."""
    paths = [*ROOT.glob("*.md"), *ROOT.glob("docs/**/*.md"), *ROOT.glob("deploy/**/*.md")]
    return {
        path.relative_to(ROOT).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted(paths)
        if path.name != "CHANGELOG.md"
    }


def _named(text: str) -> Iterator[str]:
    """Yield the commands of the fenced blocks and those that stand in code quotes."""
    for block in re.findall(r"^ *```[^\n]*\n(.*?)^ *```", text, re.M | re.S):
        for line in block.replace("\\\n", " ").splitlines():
            if found := _RUN.match(line.strip()):
                yield found[1]
    for quoted in _QUOTED.finditer(text):
        yield " ".join(quoted[2].split())


def test_every_command_on_a_page_exists() -> None:
    commands = [(page, command) for page, text in _pages().items() for command in _named(text)]
    wrong = [f"{page}: {word!r} in {c}" for page, c in commands if (word := _wrong(c))]
    assert len(commands) > 100
    assert not wrong, "\n".join(wrong)


def test_every_option_is_explained_on_a_page() -> None:
    named = set(_OPTION.findall("\n".join(_pages().values())))
    missing = {
        f"{' '.join(path)} {option}"
        for path in _commands()
        for option in _LISTED.findall(_help(path))
        if option not in named
    }
    assert not missing, "\n".join(sorted(missing))


def test_every_row_of_further_options_names_an_option_with_its_default() -> None:
    table = _pages()["docs/public-api.md"].split("\n## Further command options\n")[1]
    table = table.split("\n## ")[0]
    rows = [found for line in table.splitlines() if (found := _ROW.match(line))]
    assert len(rows) == table.count("\n| `") > 0
    for row in rows:
        shown = " ".join(_help(tuple(row["command"].split())).split())
        text = shown.split("options:", 1)[1].split(f" {row['option']} ", 1)[1].split(" --", 1)[0]
        stated = re.search(r"\(default: ([^)]+)\)", text)
        assert row["default"] == (f"`{stated[1]}`" if stated else "none"), row[0]


@pytest.mark.parametrize(
    ("command", "word"),
    [
        ("synapse-fleet journal erase", "erase"),
        ("synapse-fleet journal verify --state /srv", "--state"),
        ("synapse-fleet sync status --state-dir /srv | jq .", ""),
        ("synapse-fleet <command> --help", ""),
        ("synapse-fleet forward claim --note 'half a quote", ""),
    ],
)
def test_the_first_unknown_word_is_named(command: str, word: str) -> None:
    assert _wrong(command) == word
