# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — module mutation gate with a recorded kill-rate floor
"""Mutate whole modules and hold each target's kill rate to its recorded floor.

Every comparison, boolean operator, ``not`` and boolean constant of a target
module yields one mutant. Each mutant is written into a disposable copy of
``src/``, and the target's tests run against it in a fresh interpreter (the
``spawn`` start method), so the checkout is never modified. A mutant is killed
only when the tests fail (pytest exit 1). It survives when they pass, is invalid
on any other exit, and is unknown when it times out. The tests must first pass
against the unmutated copy, or the target fails without trying a mutant. The
kill rate is ``killed / (killed + survived + unknown)``; invalid mutants are
left out.

Examples
--------
Run every target of the committed configuration::

    python -m tools.mutation_gate --config tools/mutation_targets.toml --report mutation
"""

from __future__ import annotations

import argparse
import ast
import json
import multiprocessing
import os
import shutil
import sys
import tempfile
import tomllib
from collections.abc import Callable, Iterator, Sequence
from dataclasses import asdict, dataclass
from fractions import Fraction
from pathlib import Path
from typing import Final, Literal, cast

Outcome = Literal["killed", "survived", "invalid", "unknown"]
_OUTCOMES: Final = ("killed", "survived", "invalid", "unknown")
Runner = Callable[[Path, Sequence[str], float], Outcome]

COMPARISON_SWAPS: Final[dict[type[ast.cmpop], type[ast.cmpop]]] = {
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Lt: ast.GtE,
    ast.GtE: ast.Lt,
    ast.Gt: ast.LtE,
    ast.LtE: ast.Gt,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
}
"""Each comparison operator and the operator that negates it."""

PYTEST_STATUS_OFFSET: Final = 64
"""Added to pytest's status by the child, so a crash before pytest cannot pass for a kill."""


@dataclass(frozen=True)
class Mutant:
    """One single-point change: where it is and what it does."""

    index: int
    line: int
    column: int
    operator: str


@dataclass(frozen=True)
class Target:
    """A module, the tests that must kill its mutants, and the floor they must reach."""

    name: str
    module: str
    tests: tuple[str, ...]
    floor: Fraction
    timeout: float


def _sites(tree: ast.Module) -> Iterator[tuple[ast.expr, str]]:
    """Yield every mutable expression in source order with the mutation it receives."""
    nodes = sorted(
        (node for node in ast.walk(tree) if isinstance(node, ast.expr)),
        key=lambda node: (node.lineno, node.col_offset),
    )
    for node in nodes:
        if isinstance(node, ast.Compare):
            for position, operator in enumerate(node.ops):
                swapped = COMPARISON_SWAPS[type(operator)]
                yield node, f"{type(operator).__name__}->{swapped.__name__}@{position}"
        elif isinstance(node, ast.BoolOp):
            yield node, "And->Or" if isinstance(node.op, ast.And) else "Or->And"
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            yield node, "drop-not"
        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            yield node, f"{node.value}->{not node.value}"


def mutants(source: str) -> tuple[Mutant, ...]:
    """List the mutants of one module's source, numbered in source order."""
    return tuple(
        Mutant(index, node.lineno, node.col_offset, operator)
        for index, (node, operator) in enumerate(_sites(ast.parse(source)))
    )


def mutate(source: str, mutant: Mutant) -> str:
    """Return the module source with exactly ``mutant`` applied.

    Raises
    ------
    ValueError
        If the source has no mutant with that index and operator.
    """
    tree = ast.parse(source)
    for index, (node, operator) in enumerate(_sites(tree)):
        if index != mutant.index or operator != mutant.operator:
            continue
        if isinstance(node, ast.Compare):
            position = int(operator.rsplit("@", 1)[1])
            node.ops[position] = COMPARISON_SWAPS[type(node.ops[position])]()
        elif isinstance(node, ast.BoolOp):
            node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()
        elif isinstance(node, ast.UnaryOp):
            # ``not not x`` keeps the truth of ``x``: the negation is dropped in place.
            node.operand = ast.UnaryOp(op=ast.Not(), operand=node.operand)
        else:
            # _sites yields a boolean constant for every other mutation.
            constant = cast(ast.Constant, node)
            constant.value = not constant.value
        return ast.unparse(tree)
    raise ValueError(f"mutant {mutant.index} ({mutant.operator}) is not in this source")


def _child(source_root: str, rootdir: str, tests: list[str]) -> None:
    """Run the tests in this fresh interpreter and exit with pytest's status plus the offset."""
    # No bytecode is written into the copy: a cached module whose source has the
    # same size and the same whole-second mtime as the next mutant would be loaded
    # in its place, and that mutant would be judged on the previous code.
    sys.dont_write_bytecode = True
    sys.path.insert(0, source_root)
    quiet = os.open(os.devnull, os.O_WRONLY)
    os.dup2(quiet, 1)
    os.dup2(quiet, 2)
    import pytest

    arguments = ["-x", "-q", "-p", "no:cacheprovider", "-o", "addopts=", f"--rootdir={rootdir}"]
    sys.exit(PYTEST_STATUS_OFFSET + int(pytest.main([*arguments, *tests])))


def classify(exitcode: int) -> Outcome:
    """Map a finished child's exit code to an outcome.

    Only an exit that carries the offset came from pytest. Anything else, such as
    a child that failed before pytest ran and exited with 1, is invalid, never killed.
    """
    if exitcode == PYTEST_STATUS_OFFSET + 1:
        return "killed"
    return "survived" if exitcode == PYTEST_STATUS_OFFSET else "invalid"


def run_tests(source_root: Path, tests: Sequence[str], timeout: float) -> Outcome:
    """Classify one mutant by running its target's tests in a spawned interpreter."""
    context = multiprocessing.get_context("spawn")
    process = context.Process(target=_child, args=(str(source_root), str(Path.cwd()), list(tests)))
    process.start()
    process.join(timeout)
    if process.is_alive():
        process.kill()
        process.join()
        return "unknown"
    return classify(process.exitcode or 0)


def run_target(root: Path, target: Target, runner: Runner = run_tests) -> dict[str, object]:
    """Mutate one target module and classify every mutant against its tests.

    The tests first run against the unmutated copy. Unless they pass there, no
    mutant is tried and the target fails: a kill would not be attributable.
    """
    module = root / target.module
    source = module.read_text(encoding="utf-8")
    relative = module.relative_to(root / "src")
    results: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix="fleet-mutant-") as scratch:
        copy = Path(scratch) / "src"
        shutil.copytree(root / "src", copy, ignore=shutil.ignore_patterns("__pycache__"))
        baseline = runner(copy, target.tests, target.timeout)
        for mutant in mutants(source) if baseline == "survived" else ():
            (copy / relative).write_text(mutate(source, mutant), encoding="utf-8")
            outcome = runner(copy, target.tests, target.timeout)
            results.append({**asdict(mutant), "outcome": outcome})
        (copy / relative).write_text(source, encoding="utf-8")
    counts = {name: sum(r["outcome"] == name for r in results) for name in _OUTCOMES}
    scored = counts["killed"] + counts["survived"] + counts["unknown"]
    rate = Fraction(counts["killed"], scored) if scored else Fraction(0)
    return {
        "target": target.name,
        "module": target.module,
        "baseline": baseline,
        "counts": counts,
        "kill_rate": float(rate),
        "floor": float(target.floor),
        "passed": baseline == "survived" and scored > 0 and rate >= target.floor,
        "mutants": results,
    }


def load_targets(config: Path) -> tuple[Target, ...]:
    """Read the committed targets: module, tests, floor and per-mutant timeout.

    Raises
    ------
    ValueError
        If a target is missing a field, names no tests, or has a floor outside [0, 1].
    """
    document = tomllib.loads(config.read_text(encoding="utf-8"))
    targets: list[Target] = []
    for entry in document.get("target", []):
        try:
            target = Target(
                name=str(entry["name"]),
                module=str(entry["module"]),
                tests=tuple(str(test) for test in entry["tests"]),
                floor=Fraction(str(entry["floor"])),
                timeout=float(entry.get("timeout", 120)),
            )
        except (KeyError, TypeError) as error:
            raise ValueError(f"mutation target is incomplete: {error}") from None
        if not target.tests or not 0 <= target.floor <= 1:
            raise ValueError(f"mutation target {target.name} needs tests and a floor in [0, 1]")
        targets.append(target)
    if not targets:
        raise ValueError("the mutation configuration names no target")
    return tuple(targets)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--target", action="append", default=[], help="run only these targets")
    return parser


def main(argv: Sequence[str] | None = None, runner: Runner = run_tests) -> int:
    """Run the configured targets, write one JSON report each, and apply the floors."""
    arguments = _parser().parse_args(argv)
    try:
        targets = load_targets(arguments.config)
    except (OSError, ValueError) as error:
        print(f"mutation gate: FAIL: {error}", file=sys.stderr)
        return 2
    chosen = [t for t in targets if not arguments.target or t.name in arguments.target]
    arguments.report.mkdir(parents=True, exist_ok=True)
    status = 0
    for target in chosen:
        report = run_target(Path.cwd(), target, runner)
        (arguments.report / f"{target.name}.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        counts = report["counts"]
        verdict = "PASS" if report["passed"] else "FAIL"
        print(
            f"mutation gate: {target.name}: {verdict} kill rate {report['kill_rate']:.4f} "
            f"(floor {report['floor']:.4f}; baseline {report['baseline']}; {counts})"
        )
        status = status if report["passed"] else 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
