# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — private-member access ledger gate
"""Hold every access to another object's private member to a reviewed ledger.

A module that reaches into another object's private members couples itself to
that object's internals. This gate counts such accesses with the open-source
core's exact rule and refuses any that ``tools/private_access_budget.toml``
does not allow. It measures private access only; the core's other structure
measures are deliberately out of scope.

The rule is copied from SYNAPSE CHANNEL commit ``e637867c``,
``tools/structure_measures.py::_private_access_names``, whose source text has
the SHA-256 digest ``6a7dde1b736a81ea7dfbda38981c04c4354658197d1a321f4ebcd378e741ca4d``.
An ``ast.Attribute`` whose value is a bare name and whose attribute starts with
``_`` and is not a dunder (``__x__``) is one access, spelt ``owner.attr``,
unless the owner is ``self`` or ``cls``. When the core changes that rule, Fleet
follows in its own commit.

The ledger allows a spelling globally or for one module only. Every allowance
needs its own ``[[exceptions]]`` entry with ``measure = "configuration"``, a
reason, an owner and a review date, so an allowance can never be added
silently; an exception past its review date fails the check. The measured
roots must keep ``src/synapse_fleet`` and ``tools``.

Run ``python tools/check_private_access.py --check`` from the repository root.
It reads the working tree, so an untracked module below a root is measured too;
that can only add a refusal, never hide a tracked access. The exit status is
``0`` when the ledger holds, ``1`` on violations and ``2`` when the ledger, a
root or a source cannot be read.
"""

from __future__ import annotations

import argparse
import ast
import datetime
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

__all__ = [
    "Ledger",
    "LedgerError",
    "Violation",
    "check_tree",
    "main",
    "measure_tree",
    "parse_ledger",
    "private_access_names",
]

REPO_ROOT: Final = Path(__file__).resolve().parents[1]
DEFAULT_LEDGER: Final = "tools/private_access_budget.toml"
SCHEMA: Final = 1
CONFIGURATION: Final = "configuration"
PRIVATE_ACCESS: Final = "private_access"
REQUIRED_ROOTS: Final = ("src/synapse_fleet", "tools")
_OWN_NAMES: Final = frozenset({"self", "cls"})
_LEDGER_KEYS: Final = frozenset({"schema", "roots", "allowed_private_access", "exceptions"})
_ALLOWANCE_KEYS: Final = frozenset({"names", "modules"})
_EXCEPTION_FIELDS: Final = ("unit", "measure", "allowed", "reason", "owner", "review_by")

Observed = dict[str, tuple[str, ...]]
"""Per measured module path, every private-access spelling in source order."""


class LedgerError(ValueError):
    """The ledger, a measured root or a source file cannot be read or judged."""


@dataclass(frozen=True)
class Violation:
    """One broken rule.

    Attributes
    ----------
    code : str
        Stable reason code, for example ``unlisted_private_access``.
    measure : str
        ``private_access`` for an access, ``configuration`` for a ledger rule.
    unit : str
        ``path::owner.attr``, a module path, a global spelling or ``roots``.
    detail : str
        The facts involved, for a person.
    """

    code: str
    measure: str
    unit: str
    detail: str

    def render(self) -> str:
        """Return the one-line report of this violation.

        Returns
        -------
        str
            ``code: measure unit: detail``, the core checker's shape.
        """
        return f"{self.code}: {self.measure} {self.unit}: {self.detail}"


@dataclass(frozen=True)
class Ledger:
    """The parsed private-access ledger.

    Attributes
    ----------
    roots : tuple[str, ...]
        Repository-relative directories that are measured.
    allowed_private : frozenset[str]
        Spellings allowed in every measured module.
    allowed_private_by_module : dict[str, frozenset[str]]
        Spellings allowed only in the named module path.
    exceptions : tuple[dict[str, Any], ...]
        The reviewed record of every allowance.
    """

    roots: tuple[str, ...]
    allowed_private: frozenset[str]
    allowed_private_by_module: dict[str, frozenset[str]] = field(default_factory=dict)
    exceptions: tuple[dict[str, Any], ...] = ()

    def allowance_units(self) -> tuple[str, ...]:
        """Return every allowance as its exception unit, sorted.

        Returns
        -------
        tuple[str, ...]
            Global spellings, and ``path::owner.attr`` for module-scoped ones.
        """
        scoped = (
            f"{path}::{name}"
            for path, names in self.allowed_private_by_module.items()
            for name in names
        )
        return tuple(sorted((*self.allowed_private, *scoped)))

    def excepted(self, unit: str) -> dict[str, Any] | None:
        """Return the exception recorded for an allowance unit, if any.

        Parameters
        ----------
        unit : str
            A global spelling or ``path::owner.attr``.

        Returns
        -------
        dict[str, Any] or None
            The exception entry, or ``None`` when the unit has none.
        """
        for entry in self.exceptions:
            if entry["unit"] == unit:
                return entry
        return None


def private_access_names(tree: ast.Module) -> list[str]:
    """Return every ``owner._attr`` access to a private member other than ``self`` or ``cls``.

    Parameters
    ----------
    tree : ast.Module
        A parsed module.

    Returns
    -------
    list[str]
        One spelling per occurrence, in ``ast.walk`` order.
    """
    found: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Attribute) or not isinstance(node.value, ast.Name):
            continue
        attribute = node.attr
        private = attribute.startswith("_") and not (
            attribute.startswith("__") and attribute.endswith("__")
        )
        owner = node.value.id
        if private and owner not in _OWN_NAMES:
            found.append(f"{owner}.{attribute}")
    return found


def _malformed(reason: str) -> LedgerError:
    """Return the error for a ledger that does not follow its schema."""
    return LedgerError(f"ledger_malformed: {reason}")


def _names(raw: object, where: str) -> frozenset[str]:
    """Validate a non-empty list of distinct, non-blank spellings."""
    if (
        not isinstance(raw, list)
        or not all(isinstance(name, str) and name.strip() for name in raw)
        or len(set(raw)) != len(raw)
    ):
        raise _malformed(f"{where} must be an array of distinct names")
    return frozenset(raw)


def _allowances(raw: object) -> tuple[frozenset[str], dict[str, frozenset[str]]]:
    """Parse ``[allowed_private_access]`` with its global and module-scoped names."""
    if not isinstance(raw, dict):
        raise _malformed("allowed_private_access must be a table")
    unknown = set(raw) - _ALLOWANCE_KEYS
    if unknown:
        raise _malformed(f"unknown allowed_private_access key {sorted(unknown)}")
    names = _names(raw.get("names", []), "allowed_private_access.names")
    modules_raw = raw.get("modules", {})
    if not isinstance(modules_raw, dict):
        raise _malformed("allowed_private_access.modules must be a table")
    modules: dict[str, frozenset[str]] = {}
    for path, entries in modules_raw.items():
        if not path.strip():
            raise _malformed("allowed_private_access.modules keys must be non-empty paths")
        modules[path] = _names(entries, f"allowed_private_access.modules.{path}")
        if not modules[path]:
            raise _malformed(f"allowed_private_access.modules.{path} must not be empty")
    return names, modules


def _exception(entry: object) -> dict[str, Any]:
    """Validate one ``[[exceptions]]`` entry of the configuration measure."""
    if not isinstance(entry, dict):
        raise _malformed("every exception must be a table")
    unit = entry.get("unit", "?")
    if set(entry) != set(_EXCEPTION_FIELDS):
        raise _malformed(f"exception {unit} must have exactly {list(_EXCEPTION_FIELDS)}")
    for key in ("unit", "reason", "owner"):
        if not isinstance(entry[key], str) or not entry[key].strip():
            raise _malformed(f"exception {unit} needs a non-empty {key}")
    if entry["measure"] != CONFIGURATION:
        raise _malformed(f"exception {unit} names a measure other than {CONFIGURATION}")
    allowed = entry["allowed"]
    if isinstance(allowed, bool) or allowed != 0:
        raise _malformed(f"exception {unit} must record allowed = 0")
    try:
        datetime.date.fromisoformat(str(entry["review_by"]))
    except ValueError as error:
        raise _malformed(f"review_by of {unit} is not an ISO date") from error
    return dict(entry)


def parse_ledger(text: str) -> Ledger:
    """Parse and validate the text of the private-access ledger.

    Parameters
    ----------
    text : str
        Content of ``private_access_budget.toml``.

    Returns
    -------
    Ledger
        The validated ledger.

    Raises
    ------
    LedgerError
        When the text is not TOML, has another schema or an unknown key, drops
        a required root, or holds a malformed allowance or exception.
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise _malformed(str(error)) from error
    unknown = set(data) - _LEDGER_KEYS
    if unknown:
        raise _malformed(f"unknown ledger key {sorted(unknown)}")
    schema = data.get("schema")
    if isinstance(schema, bool) or schema != SCHEMA:
        raise _malformed(f"schema must be {SCHEMA}")
    roots = data.get("roots")
    if not isinstance(roots, list) or not all(isinstance(r, str) and r.strip() for r in roots):
        raise _malformed("roots must be an array of paths")
    missing = [root for root in REQUIRED_ROOTS if root not in roots]
    if missing:
        raise _malformed(f"roots must keep {missing}")
    names, modules = _allowances(data.get("allowed_private_access", {}))
    scoped = {name for entries in modules.values() for name in entries}
    both = sorted(names & scoped)
    if both:
        # A global allowance already covers every module, and the overlap would hide a stale one.
        raise _malformed(f"names allowed both globally and for a module: {both}")
    raw_exceptions = data.get("exceptions", [])
    if not isinstance(raw_exceptions, list):
        raise _malformed("exceptions must be an array of tables")
    exceptions = tuple(_exception(entry) for entry in raw_exceptions)
    units = [entry["unit"] for entry in exceptions]
    if len(set(units)) != len(units):
        raise _malformed("every exception unit must be recorded once")
    return Ledger(tuple(roots), names, modules, exceptions)


def _measure_sources(sources: Iterable[tuple[str, str]]) -> Observed:
    """Measure ``(path, text)`` pairs; a source that cannot be parsed is refused."""
    observed: Observed = {}
    for path, text in sources:
        try:
            tree = ast.parse(text, filename=path)
        except SyntaxError as error:
            detail = f"{path}: {error.msg} (line {error.lineno})"
            raise LedgerError(f"source_unreadable: {detail}") from error
        observed[path] = tuple(private_access_names(tree))
    return observed


def measure_tree(repository: Path, roots: Iterable[str]) -> Observed:
    """Measure every Python module below the roots of a working tree.

    Parameters
    ----------
    repository : Path
        Repository root; module paths are relative to it.
    roots : Iterable[str]
        Repository-relative directories to measure.

    Returns
    -------
    dict[str, tuple[str, ...]]
        Every measured module path with its private-access spellings.

    Raises
    ------
    LedgerError
        When a root is not a directory or a module cannot be read as Python.
    """
    sources: list[tuple[str, str]] = []
    for root in roots:
        directory = repository / root
        if not directory.is_dir():
            raise LedgerError(f"root_missing: measured root is not a directory: {root}")
        for path in sorted(directory.rglob("*.py")):
            key = path.relative_to(repository).as_posix()
            try:
                sources.append((key, path.read_text(encoding="utf-8")))
            except (OSError, UnicodeDecodeError) as error:
                raise LedgerError(f"source_unreadable: {key}: {error}") from error
    return _measure_sources(sources)


def check_tree(
    ledger: Ledger, observed: Mapping[str, tuple[str, ...]], today: datetime.date
) -> list[Violation]:
    """Compare the measured accesses with the ledger.

    Parameters
    ----------
    ledger : Ledger
        The private-access ledger.
    observed : Mapping[str, tuple[str, ...]]
        Output of :func:`measure_tree`.
    today : datetime.date
        Date against which exception review dates are judged.

    Returns
    -------
    list[Violation]
        Unlisted accesses; module allowances whose path is not measured or
        whose name is unused; unused global allowances; allowances without an
        exception; exceptions without an allowance; expired exceptions. Empty
        when the ledger describes the tree exactly.
    """
    found: list[Violation] = []
    used: set[str] = set()
    for path, spellings in sorted(observed.items()):
        allowed = ledger.allowed_private | ledger.allowed_private_by_module.get(path, frozenset())
        for name in sorted(set(spellings)):
            if name in allowed:
                used.add(name)
                continue
            detail = f"{spellings.count(name)} occurrence(s) not allowed by the ledger"
            found.append(
                Violation("unlisted_private_access", PRIVATE_ACCESS, f"{path}::{name}", detail)
            )
    for path, names in sorted(ledger.allowed_private_by_module.items()):
        if path not in observed:
            detail = "module path does not exist in measured roots"
            found.append(Violation("allowed_module_missing", CONFIGURATION, path, detail))
            continue
        for name in sorted(names - set(observed[path])):
            detail = "allowed private name is not used in this module; remove it"
            found.append(
                Violation("stale_allowed_private", CONFIGURATION, f"{path}::{name}", detail)
            )
    for name in sorted(ledger.allowed_private - used):
        detail = "allowed private name is not used in any measured module; remove it"
        found.append(Violation("stale_allowed_private", CONFIGURATION, name, detail))
    units = set(ledger.allowance_units())
    for unit in sorted(units):
        if ledger.excepted(unit) is None:
            detail = "every allowance needs an exception with a reason, an owner and a review date"
            found.append(Violation("allowance_without_exception", CONFIGURATION, unit, detail))
    for entry in ledger.exceptions:
        unit = entry["unit"]
        if unit not in units:
            detail = "the exception names no allowance; remove it"
            found.append(Violation("exception_unused", CONFIGURATION, unit, detail))
        elif datetime.date.fromisoformat(str(entry["review_by"])) < today:
            found.append(
                Violation(
                    "exception_expired", CONFIGURATION, unit, f"review_by {entry['review_by']}"
                )
            )
    return found


def _run_check(arguments: argparse.Namespace, repository: Path) -> int:
    """Judge the working tree against its ledger and print one line per finding."""
    try:
        text = (repository / arguments.ledger).read_text(encoding="utf-8")
    except OSError as error:
        raise LedgerError(f"ledger_missing: {error}") from error
    ledger = parse_ledger(text)
    found = check_tree(ledger, measure_tree(repository, ledger.roots), datetime.date.today())
    for violation in found:
        print(violation.render())
    if found:
        print(f"private-access ledger: {len(found)} violation(s)")
        return 1
    print(
        f"private-access ledger holds: {len(ledger.allowance_units())} allowance(s), "
        f"{len(ledger.exceptions)} exception(s)"
    )
    return 0


def _parse_arguments(argv: list[str] | None) -> argparse.Namespace:
    """Parse the command line."""
    parser = argparse.ArgumentParser(description="Check the private-access ledger.")
    parser.add_argument(
        "--check", action="store_true", required=True, help="Fail when the ledger is broken."
    )
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Repository root.")
    parser.add_argument("--ledger", default=DEFAULT_LEDGER, help="Ledger path below the root.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Run the gate.

    Parameters
    ----------
    argv : list[str] or None
        Arguments without the program name; ``None`` reads ``sys.argv``.

    Returns
    -------
    int
        ``0`` when the ledger holds, ``1`` on violations, ``2`` when the ledger,
        a root or a source file cannot be read.
    """
    arguments = _parse_arguments(argv)
    repository = arguments.root.resolve()
    try:
        return _run_check(arguments, repository)
    except LedgerError as error:
        print(f"private-access ledger cannot be judged: {error}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
