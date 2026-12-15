# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — local preflight over every committed hook
"""Run the repository's commit and push hooks over every file, then report.

The preflight is the static gate a maintainer runs before pushing: each hook in
``.pre-commit-config.yaml`` for the chosen stages, over all files, through
pre-commit's own entry point. The test suites are not run here; hosted CI runs
them on every push, so a workstation does not spend its compute on them.

Every stage runs even after one fails, so a single run lists everything to fix.
The command returns 0 only when every stage passed, 1 when a stage failed and 2
when pre-commit is not installed.

Examples
--------
List the stages without running them::

    python tools/preflight.py --list

Run only the commit-stage hooks::

    python tools/preflight.py --stage commit
"""

from __future__ import annotations

import argparse
import importlib
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Final, cast

Entry = Callable[[Sequence[str] | None], int]
"""pre-commit's command entry point: its arguments in, its exit status out."""


@dataclass(frozen=True)
class Stage:
    """One preflight stage: a name and the pre-commit arguments that run it."""

    name: str
    arguments: tuple[str, ...]


STAGES: Final = (
    Stage("commit", ("run", "--all-files", "--show-diff-on-failure")),
    Stage("push", ("run", "--all-files", "--hook-stage", "pre-push")),
)
"""The stages in the order they run: the commit hooks first, then the push hooks."""


class PreCommitMissingError(RuntimeError):
    """Raised when pre-commit cannot be imported in the running interpreter."""


def load_pre_commit() -> Entry:
    """Return pre-commit's command entry point from the running interpreter.

    Returns
    -------
    Entry
        ``pre_commit.main.main``.

    Raises
    ------
    PreCommitMissingError
        If pre-commit is not installed.
    """
    try:
        module = importlib.import_module("pre_commit.main")
    except ImportError as exc:
        raise PreCommitMissingError(
            "pre-commit is not installed; install requirements-dev.txt first"
        ) from exc
    return cast(Entry, module.main)


def select(name: str) -> tuple[Stage, ...]:
    """Return the stages to run for ``name``: one stage by name, or ``all``.

    Raises
    ------
    ValueError
        If ``name`` names no stage.
    """
    if name == "all":
        return STAGES
    chosen = tuple(stage for stage in STAGES if stage.name == name)
    if not chosen:
        raise ValueError(f"unknown preflight stage: {name}")
    return chosen


def run(stages: Sequence[Stage], entry: Entry) -> dict[str, int]:
    """Run every stage through ``entry`` and return each stage's exit status."""
    results: dict[str, int] = {}
    for stage in stages:
        print(f"preflight: {stage.name} hooks", flush=True)
        results[stage.name] = entry(list(stage.arguments))
    return results


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--stage",
        choices=("all", *(stage.name for stage in STAGES)),
        default="all",
        help="run one stage, or all of them (the default)",
    )
    parser.add_argument("--list", action="store_true", help="print the stages and exit")
    return parser


def main(argv: Sequence[str] | None = None, *, entry: Entry | None = None) -> int:
    """Run the chosen stages and print one result line per stage.

    Parameters
    ----------
    argv:
        Command-line arguments; ``None`` reads ``sys.argv``.
    entry:
        The pre-commit entry point; ``None`` loads the installed one.

    Returns
    -------
    int
        0 when every stage passed, 1 when any failed, 2 without pre-commit.
    """
    arguments = _parser().parse_args(argv)
    stages = select(arguments.stage)
    if arguments.list:
        for stage in stages:
            print(f"{stage.name}: pre-commit {' '.join(stage.arguments)}")
        return 0
    try:
        resolved = entry if entry is not None else load_pre_commit()
    except PreCommitMissingError as exc:
        print(f"preflight: {exc}", file=sys.stderr)
        return 2
    results = run(stages, resolved)
    for name, status in results.items():
        print(f"preflight: {name}: {'PASS' if status == 0 else f'FAIL ({status})'}")
    return 0 if all(status == 0 for status in results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
