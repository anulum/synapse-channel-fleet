# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — Ruff cyclomatic complexity budget
"""Enforce the recorded Ruff C901 ceilings for package functions."""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess  # nosec B404
import sys
import tempfile
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import TypedDict

from tools.complexity_revision import (
    ComplexityError,
    read_git,
    read_sources,
    resolve_commit,
    walk_range,
)

ROOT = Path(__file__).resolve().parents[1]
LEDGER = "tools/complexity_budget.toml"
SOURCE = "src"
LIMIT = 10
RULE = "C901"
_COMPLEXITY = re.compile(
    r"`(?P<name>[^`]+)` is too complex \((?P<score>[0-9]+) > (?P<limit>[0-9]+)\)$"
)


class Location(TypedDict):
    """The source line reported by Ruff."""

    row: int


class Diagnostic(TypedDict):
    """The Ruff diagnostic fields that identify a complexity measurement."""

    code: str
    message: str
    filename: str
    location: Location


def _definitions(node: ast.AST, prefix: str = "") -> Iterator[tuple[str, int, str]]:
    """Yield qualified function names, including local and conditional definitions."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        name = prefix + node.name
        yield name, node.lineno, node.name
        prefix = name + ".<locals>."
    elif isinstance(node, ast.ClassDef):
        prefix += node.name + "."
    for child in ast.iter_child_nodes(node):
        yield from _definitions(child, prefix)


def _function_names(path: Path, root: Path) -> dict[int, tuple[str, str]]:
    """Index definitions by source line and distinguish repeated qualified names."""
    module_key = path.relative_to(root).as_posix()
    seen: dict[str, int] = {}
    names: dict[int, tuple[str, str]] = {}
    for qualified, line, name in _definitions(ast.parse(path.read_bytes(), filename=str(path))):
        occurrence = seen[qualified] = seen.get(qualified, 0) + 1
        suffix = f"#{occurrence}" if occurrence > 1 else ""
        names[line] = (f"{module_key}::{qualified}{suffix}", name)
    return names


def read_diagnostics(root: Path, raw: bytes, status: int) -> dict[str, int]:
    """Bind Ruff diagnostics to unique definitions in the measured source."""
    diagnostics: list[Diagnostic] = json.loads(raw)
    if not isinstance(diagnostics, list) or bool(diagnostics) != (status == 1):
        raise ComplexityError("Ruff returned an inconsistent measurement")
    names: dict[Path, dict[int, tuple[str, str]]] = {}
    observed: dict[str, int] = {}
    for item in diagnostics:
        path = Path(item["filename"])
        message = item["message"]
        match = _COMPLEXITY.fullmatch(message)
        if item["code"] != RULE or match is None or int(match["limit"]) != LIMIT:
            raise ComplexityError(f"{path}: unexpected Ruff diagnostic: {message}")
        if path not in names:
            names[path] = _function_names(path, root)
        row = item["location"]["row"]
        # Ruff locates the identifier, which can follow a continued def line.
        definition_line = max(line for line in names[path] if line <= row)
        key, name = names[path][definition_line]
        score = int(match["score"])
        if score <= LIMIT or match["name"] != name or key in observed:
            raise ComplexityError(
                f"{key}: Ruff diagnostic could not be bound to a unique definition"
            )
        observed[key] = score
    return observed


def _measure(root: Path) -> dict[str, int]:
    """Run the pinned Ruff independently of repository configuration and noqa."""
    if not (root / SOURCE).is_dir():
        raise ComplexityError(f"source directory is missing: {SOURCE}")
    result = subprocess.run(  # nosec B603
        [
            sys.executable,
            "-I",
            "-m",
            "ruff",
            "check",
            "--isolated",
            "--ignore-noqa",
            "--no-respect-gitignore",
            "--no-cache",
            "--select",
            RULE,
            "--target-version",
            "py311",
            "--config",
            'include=["*.py"]',
            "--config",
            "exclude=[]",
            "--config",
            f"lint.mccabe.max-complexity={LIMIT}",
            "--output-format",
            "json",
            SOURCE,
        ],
        cwd=root,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if result.returncode not in (0, 1) or result.stderr:
        detail = result.stderr.decode(errors="replace").strip()
        raise ComplexityError(f"Ruff measurement failed: {detail}")
    return read_diagnostics(root, result.stdout, result.returncode)


def _measure_revision(root: Path, revision: str) -> dict[str, int]:
    """Measure the exact committed source instead of switching the checkout."""
    sources = read_sources(root, revision, SOURCE)
    with tempfile.TemporaryDirectory(prefix="fleet-complexity-") as temporary:
        checkout = Path(temporary).resolve()
        for name, content in sources.items():
            path = checkout / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        return _measure(checkout)


def _parse_ledger(text: str) -> dict[str, int]:
    """Read the fixed threshold and recorded over-limit scores."""
    data = tomllib.loads(text)
    limit = data.get("max_complexity")
    if set(data) != {"max_complexity", "ceilings"} or type(limit) is not int or limit != LIMIT:
        raise ComplexityError(
            f"{LEDGER}: max_complexity must be {LIMIT} and ceilings must be present"
        )
    ceilings = data["ceilings"]
    if not isinstance(ceilings, dict):
        raise ComplexityError(f"{LEDGER}: ceilings must be a table")
    scores: dict[str, int] = {}
    for key, score in ceilings.items():
        if type(score) is not int or score <= LIMIT:
            raise ComplexityError(f"{LEDGER}: {key} must have an integer score above {LIMIT}")
        scores[key] = score
    return scores


def _ledger_at(root: Path, revision: str) -> dict[str, int] | None:
    """Return the committed ledger, or None for a pre-adoption revision."""
    if not read_git(root, "ls-tree", "--name-only", revision, "--", LEDGER):
        return None
    return _parse_ledger(read_git(root, "show", f"{revision}:{LEDGER}").decode("utf-8"))


def _judge(
    label: str, declared: dict[str, int], measured: dict[str, int], last: dict[str, int]
) -> bool:
    """Require exact measured ceilings and refuse any increase."""
    problems = []
    for key in sorted(declared.keys() | measured.keys()):
        recorded = declared.get(key, LIMIT)
        observed = measured.get(key, LIMIT)
        previous = last.get(key, LIMIT)
        if observed != recorded:
            measurement = f"at most {LIMIT}" if observed == LIMIT else str(observed)
            problems.append(f"{key}: measured {measurement}, recorded {recorded}")
        if max(observed, recorded) > previous:
            problems.append(f"{key}: ceiling rose from {previous} to {max(observed, recorded)}")
    for problem in problems:
        print(f"{label}: {problem}")
    if not problems:
        print(f"{label}: complexity budget holds ({len(declared)} ceilings, limit {LIMIT})")
    return not problems


def _check_revision(root: Path, revision: str) -> bool:
    """Judge a committed budget against the source and its first parent."""
    ancestry = read_git(root, "rev-list", "--parents", "-n", "1", revision).decode("ascii").split()
    parent = ancestry[1] if len(ancestry) > 1 else None
    declared = _ledger_at(root, revision)
    previous = _ledger_at(root, parent) if parent else None
    if declared is None:
        if previous is not None:
            raise ComplexityError(f"{revision}: removed {LEDGER}")
        print(f"{revision}: predates the complexity budget")
        return True
    measured = _measure_revision(root, revision)
    if previous is None:
        previous = _measure_revision(root, parent) if parent else measured
    return _judge(revision, declared, measured, previous)


def main(argv: list[str] | None = None) -> int:
    """Check the working tree or a committed range, or print measured ceilings."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--baseline", metavar="REV", help="compare the working tree with REV")
    mode.add_argument("--report", action="store_true", help="print measured ceilings as TOML")
    mode.add_argument("--walk-from", metavar="REV", help="check each pushed first-parent commit")
    parser.add_argument("--to", metavar="REV", default="HEAD")
    parser.add_argument("--default-branch", metavar="REF")
    parser.add_argument("--max-commits", type=int, default=100)
    args = parser.parse_args(argv)
    root: Path = args.root.resolve()
    try:
        if args.report:
            measured = _measure(root)
            print(f"max_complexity = {LIMIT}\n\n[ceilings]")
            for key, score in sorted(measured.items()):
                print(f"{json.dumps(key)} = {score}")
            return 0
        if args.walk_from is not None:
            if args.max_commits < 1:
                raise ComplexityError("--max-commits must be positive")
            revisions = walk_range(
                root,
                args.walk_from,
                args.to,
                default_branch=args.default_branch,
                max_commits=args.max_commits,
            )
            results = [_check_revision(root, revision) for revision in revisions]
            return int(not all(results))
        baseline = resolve_commit(root, args.baseline or "HEAD")
        declared = _parse_ledger((root / LEDGER).read_text(encoding="utf-8"))
        previous = _ledger_at(root, baseline)
        if previous is None:
            previous = _measure_revision(root, baseline)
        return int(not _judge("worktree", declared, _measure(root), previous))
    except (
        ValueError,
        TypeError,
        KeyError,
        OSError,
        SyntaxError,
        subprocess.SubprocessError,
    ) as error:
        print(f"complexity budget cannot be judged: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
