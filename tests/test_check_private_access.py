# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — private-member access ledger gate tests
from __future__ import annotations

import ast
import datetime
import hashlib
import importlib.util
import json
import runpy
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).parents[1]
TOOL_PATH = ROOT / "tools" / "check_private_access.py"
TODAY = datetime.date(2026, 11, 24)
FUTURE = "2027-02-22"


def _load_tool(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


TOOL = _load_tool("check_private_access")


def _names(source: str) -> list[str]:
    result: list[str] = TOOL.private_access_names(ast.parse(source))
    return result


def _exception(unit: str, review_by: str = FUTURE) -> str:
    return (
        "\n[[exceptions]]\n"
        f"unit = {json.dumps(unit)}\n"
        'measure = "configuration"\n'
        "allowed = 0\n"
        'reason = "reviewed"\n'
        'owner = "f636"\n'
        f'review_by = "{review_by}"\n'
    )


def _ledger_text(
    names: tuple[str, ...] = (),
    modules: dict[str, list[str]] | None = None,
    exceptions: tuple[str, ...] | None = None,
    roots: tuple[str, ...] = ("src/synapse_fleet", "tools"),
) -> str:
    text = f"schema = 1\nroots = {json.dumps(list(roots))}\n\n[allowed_private_access]\n"
    text += f"names = {json.dumps(list(names))}\n"
    if modules:
        text += "\n[allowed_private_access.modules]\n"
        text += "".join(f"{json.dumps(path)} = {json.dumps(n)}\n" for path, n in modules.items())
    if exceptions is None:
        units = [*names, *(f"{p}::{n}" for p, items in (modules or {}).items() for n in items)]
        exceptions = tuple(_exception(unit) for unit in units)
    return text + "".join(exceptions)


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _tree(tmp_path: Path, files: dict[str, str], ledger: str) -> Path:
    root = tmp_path / "tree"
    for relative, text in {"src/synapse_fleet/__init__.py": "", "tools/__init__.py": ""}.items():
        _write(root, relative, text)
    for relative, text in files.items():
        _write(root, relative, text)
    _write(root, "tools/private_access_budget.toml", ledger)
    return root


def _run(root: Path, *arguments: str, capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code: int = TOOL.main(["--check", "--root", str(root), *arguments])
    return code, capsys.readouterr().out


# --- The measure, ported one to one from the core's vectors -------------------------------------


def test_the_core_vector_counts_other_objects_only() -> None:
    text = (
        "import argparse\n"
        "class C:\n"
        "    def f(self, hub, other):\n"
        "        self._mine = 1\n"
        "        cls._also_mine = 2\n"
        "        hub._system()\n"
        "        hub._system()\n"
        "        other.__dict__\n"
        "        other.__mangled\n"
        "        other.public\n"
        "        hub.nested._deep\n"
        "        return argparse._SubParsersAction\n"
    )
    found = _names(text)
    assert sorted(found) == sorted(
        ["hub._system", "hub._system", "other.__mangled", "argparse._SubParsersAction"]
    )
    allowed = {"argparse._SubParsersAction"}
    assert len([name for name in found if name not in allowed]) == 3


def test_a_dunder_and_the_own_names_are_never_counted() -> None:
    assert _names("x.__init__\nx.__class__\nself._a\ncls._b\n") == []


def test_an_own_class_instance_is_still_counted() -> None:
    text = (
        "class T:\n"
        "    @classmethod\n"
        "    def load(cls):\n"
        "        trust = cls()\n"
        "        return trust._config\n"
    )
    assert _names(text) == ["trust._config"]


# The core's measure at e637867c, tools/structure_measures.py lines 176-189, verbatim.
_CORE_SOURCE = '''def _private_access_names(tree: ast.Module) -> list[str]:
    """Return every ``owner._attr`` access to a private member other than ``self`` or ``cls``."""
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
    return found'''


def _body_without_docstring(function: ast.FunctionDef) -> str:
    return ast.dump(ast.Module(body=function.body[1:], type_ignores=[]))


def test_the_measure_is_the_cores_exact_rule() -> None:
    core_digest = hashlib.sha256(_CORE_SOURCE.encode("utf-8")).hexdigest()
    tool_tree = ast.parse(TOOL_PATH.read_text(encoding="utf-8"))
    assert core_digest in (ast.get_docstring(tool_tree) or "")
    (core,) = ast.parse(_CORE_SOURCE).body
    (fleet,) = (
        node
        for node in tool_tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "private_access_names"
    )
    assert isinstance(core, ast.FunctionDef)
    assert _body_without_docstring(fleet) == _body_without_docstring(core)
    assert TOOL._OWN_NAMES == frozenset({"self", "cls"})


# --- The ledger -----------------------------------------------------------------------------------


def test_the_tracked_ledger_parses_and_names_every_allowance_once() -> None:
    text = (ROOT / "tools" / "private_access_budget.toml").read_text(encoding="utf-8")
    ledger = TOOL.parse_ledger(text)
    assert ledger.roots == ("src/synapse_fleet", "tools")
    assert ledger.allowance_units() == (
        "argparse._SubParsersAction",
        "src/synapse_fleet/federation_trust.py::trust._client_identity",
        "src/synapse_fleet/federation_trust.py::trust._federation_store",
        "src/synapse_fleet/federation_trust.py::trust._trust_config",
    )
    assert all(ledger.excepted(unit) is not None for unit in ledger.allowance_units())
    assert ledger.excepted("nobody._uses") is None


def test_the_real_fleet_tree_holds_against_its_ledger(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _run(ROOT, capsys=capsys)
    assert code == 0, out
    assert "private-access ledger holds: 4 allowance(s), 4 exception(s)" in out


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("schema = [", "ledger_malformed"),
        ("schema = 1\nroots = []\nthresholds = {}\n", "unknown ledger key ['thresholds']"),
        ('roots = ["src/synapse_fleet", "tools"]\n', "schema must be 1"),
        ('schema = true\nroots = ["src/synapse_fleet", "tools"]\n', "schema must be 1"),
        ('schema = 3\nroots = ["src/synapse_fleet", "tools"]\n', "schema must be 1"),
        ("schema = 1\nroots = 'tools'\n", "roots must be an array of paths"),
        ('schema = 1\nroots = ["tools", " "]\n', "roots must be an array of paths"),
        ('schema = 1\nroots = ["tools"]\n', "roots must keep ['src/synapse_fleet']"),
        (
            'schema = 1\nroots = ["src/synapse_fleet", "tools"]\nallowed_private_access = 3\n',
            "allowed_private_access must be a table",
        ),
        (
            'schema = 1\nroots = ["src/synapse_fleet", "tools"]\n'
            "[allowed_private_access]\nlimits = []\n",
            "unknown allowed_private_access key ['limits']",
        ),
        (
            'schema = 1\nroots = ["src/synapse_fleet", "tools"]\n'
            '[allowed_private_access]\nnames = ["a._b", "a._b"]\n',
            "allowed_private_access.names must be an array of distinct names",
        ),
        (
            'schema = 1\nroots = ["src/synapse_fleet", "tools"]\n'
            '[allowed_private_access]\nnames = [" "]\n',
            "allowed_private_access.names must be an array of distinct names",
        ),
        (
            'schema = 1\nroots = ["src/synapse_fleet", "tools"]\n'
            "[allowed_private_access]\nnames = 'a._b'\n",
            "allowed_private_access.names must be an array of distinct names",
        ),
        (
            'schema = 1\nroots = ["src/synapse_fleet", "tools"]\n'
            "[allowed_private_access]\nmodules = 3\n",
            "allowed_private_access.modules must be a table",
        ),
        (
            'schema = 1\nroots = ["src/synapse_fleet", "tools"]\n'
            '[allowed_private_access.modules]\n" " = ["a._b"]\n',
            "allowed_private_access.modules keys must be non-empty paths",
        ),
        (
            'schema = 1\nroots = ["src/synapse_fleet", "tools"]\n'
            '[allowed_private_access.modules]\n"tools/a.py" = []\n',
            "allowed_private_access.modules.tools/a.py must not be empty",
        ),
        (
            'schema = 1\nroots = ["src/synapse_fleet", "tools"]\n'
            '[allowed_private_access.modules]\n"tools/a.py" = [1]\n',
            "allowed_private_access.modules.tools/a.py must be an array of distinct names",
        ),
        (
            'schema = 1\nroots = ["src/synapse_fleet", "tools"]\nexceptions = 3\n',
            "exceptions must be an array of tables",
        ),
        (
            'schema = 1\nroots = ["src/synapse_fleet", "tools"]\nexceptions = [3]\n',
            "every exception must be a table",
        ),
    ],
)
def test_a_malformed_ledger_is_refused_by_name(text: str, reason: str) -> None:
    with pytest.raises(TOOL.LedgerError, match="^ledger_malformed: ") as refused:
        TOOL.parse_ledger(text)
    assert reason in str(refused.value)


_BASE = 'schema = 1\nroots = ["src/synapse_fleet", "tools"]\n'


@pytest.mark.parametrize(
    ("replace", "by", "reason"),
    [
        ("allowed = 0\n", "", "must have exactly"),
        ("allowed = 0\n", "allowed = 0\nlimit = 2\n", "must have exactly"),
        ('reason = "reviewed"', 'reason = " "', "needs a non-empty reason"),
        ('owner = "f636"', "owner = 3", "needs a non-empty owner"),
        ('measure = "configuration"', 'measure = "private_access"', "names a measure other"),
        ("allowed = 0", "allowed = 1", "must record allowed = 0"),
        ("allowed = 0", "allowed = false", "must record allowed = 0"),
        (f'review_by = "{FUTURE}"', 'review_by = "soon"', "is not an ISO date"),
    ],
)
def test_a_malformed_exception_is_refused_by_name(replace: str, by: str, reason: str) -> None:
    text = _BASE + _exception("a._b").replace(replace, by)
    with pytest.raises(TOOL.LedgerError, match="^ledger_malformed: ") as refused:
        TOOL.parse_ledger(text)
    assert reason in str(refused.value)


def test_a_name_allowed_both_globally_and_for_a_module_is_refused() -> None:
    text = _ledger_text(
        names=("argparse._SubParsersAction",),
        modules={"tools/a.py": ["argparse._SubParsersAction"]},
    )
    with pytest.raises(TOOL.LedgerError, match="^ledger_malformed: names allowed both globally"):
        TOOL.parse_ledger(text)


def test_an_exception_recorded_twice_is_refused() -> None:
    with pytest.raises(TOOL.LedgerError, match="recorded once"):
        TOOL.parse_ledger(_BASE + _exception("a._b") + _exception("a._b"))


def test_a_minimal_ledger_without_allowances_parses() -> None:
    ledger = TOOL.parse_ledger(_BASE)
    assert ledger.allowance_units() == ()
    assert ledger.exceptions == ()


# --- The check ------------------------------------------------------------------------------------


def _check(files: dict[str, str], ledger: str, tmp_path: Path) -> list[str]:
    root = _tree(tmp_path, files, ledger)
    parsed = TOOL.parse_ledger(ledger)
    observed = TOOL.measure_tree(root, parsed.roots)
    return [v.render() for v in TOOL.check_tree(parsed, observed, TODAY)]


def test_an_unlisted_access_is_refused_with_its_module_and_count(tmp_path: Path) -> None:
    files = {"src/synapse_fleet/reach.py": "def f(hub):\n    hub._a()\n    return hub._a\n"}
    assert _check(files, _ledger_text(), tmp_path) == [
        "unlisted_private_access: private_access src/synapse_fleet/reach.py::hub._a: "
        "2 occurrence(s) not allowed by the ledger"
    ]


def test_a_module_scoped_name_allows_only_its_own_module(tmp_path: Path) -> None:
    access = "def f(hub):\n    return hub._a\n"
    files = {"src/synapse_fleet/owner.py": access, "src/synapse_fleet/other.py": access}
    ledger = _ledger_text(modules={"src/synapse_fleet/owner.py": ["hub._a"]})
    assert _check(files, ledger, tmp_path) == [
        "unlisted_private_access: private_access src/synapse_fleet/other.py::hub._a: "
        "1 occurrence(s) not allowed by the ledger"
    ]


def test_a_global_name_allows_every_module(tmp_path: Path) -> None:
    access = "import argparse\nKIND = argparse._SubParsersAction\n"
    files = {"src/synapse_fleet/a.py": access, "tools/b.py": access}
    assert _check(files, _ledger_text(names=("argparse._SubParsersAction",)), tmp_path) == []


def test_a_module_allowance_for_a_missing_path_is_refused(tmp_path: Path) -> None:
    ledger = _ledger_text(modules={"src/synapse_fleet/gone.py": ["hub._a"]})
    assert _check({}, ledger, tmp_path) == [
        "allowed_module_missing: configuration src/synapse_fleet/gone.py: "
        "module path does not exist in measured roots"
    ]


def test_an_unused_module_allowance_is_stale(tmp_path: Path) -> None:
    files = {"src/synapse_fleet/owner.py": "def f(hub):\n    return hub._a\n"}
    ledger = _ledger_text(modules={"src/synapse_fleet/owner.py": ["hub._a", "hub._b"]})
    assert _check(files, ledger, tmp_path) == [
        "stale_allowed_private: configuration src/synapse_fleet/owner.py::hub._b: "
        "allowed private name is not used in this module; remove it"
    ]


def test_an_unused_global_allowance_is_stale(tmp_path: Path) -> None:
    assert _check({}, _ledger_text(names=("argparse._SubParsersAction",)), tmp_path) == [
        "stale_allowed_private: configuration argparse._SubParsersAction: "
        "allowed private name is not used in any measured module; remove it"
    ]


def test_an_allowance_without_an_exception_is_refused(tmp_path: Path) -> None:
    files = {"src/synapse_fleet/owner.py": "def f(hub):\n    return hub._a\n"}
    ledger = _ledger_text(modules={"src/synapse_fleet/owner.py": ["hub._a"]}, exceptions=())
    assert _check(files, ledger, tmp_path) == [
        "allowance_without_exception: configuration src/synapse_fleet/owner.py::hub._a: "
        "every allowance needs an exception with a reason, an owner and a review date"
    ]


def test_an_exception_without_an_allowance_is_unused(tmp_path: Path) -> None:
    ledger = _ledger_text(exceptions=(_exception("nobody._uses"),))
    assert _check({}, ledger, tmp_path) == [
        "exception_unused: configuration nobody._uses: the exception names no allowance; remove it"
    ]


def test_an_expired_exception_is_refused(tmp_path: Path) -> None:
    files = {"src/synapse_fleet/owner.py": "def f(hub):\n    return hub._a\n"}
    ledger = _ledger_text(
        modules={"src/synapse_fleet/owner.py": ["hub._a"]},
        exceptions=(_exception("src/synapse_fleet/owner.py::hub._a", "2026-11-23"),),
    )
    assert _check(files, ledger, tmp_path) == [
        "exception_expired: configuration src/synapse_fleet/owner.py::hub._a: review_by 2026-11-23"
    ]


def test_an_exception_due_today_still_holds(tmp_path: Path) -> None:
    files = {"src/synapse_fleet/owner.py": "def f(hub):\n    return hub._a\n"}
    ledger = _ledger_text(
        modules={"src/synapse_fleet/owner.py": ["hub._a"]},
        exceptions=(_exception("src/synapse_fleet/owner.py::hub._a", TODAY.isoformat()),),
    )
    assert _check(files, ledger, tmp_path) == []


# --- The working-tree measure ---------------------------------------------------------------------


def test_a_missing_root_is_refused(tmp_path: Path) -> None:
    with pytest.raises(TOOL.LedgerError, match="^root_missing: .*: tools$"):
        TOOL.measure_tree(tmp_path, ["tools"])


def test_a_module_that_is_not_python_is_refused(tmp_path: Path) -> None:
    _write(tmp_path, "tools/broken.py", "def f(:\n")
    with pytest.raises(TOOL.LedgerError, match="^source_unreadable: tools/broken.py: "):
        TOOL.measure_tree(tmp_path, ["tools"])


def test_a_module_that_is_not_utf8_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "tools" / "binary.py"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(TOOL.LedgerError, match="^source_unreadable: tools/binary.py: "):
        TOOL.measure_tree(tmp_path, ["tools"])


# --- The command line -----------------------------------------------------------------------------


def test_the_check_reports_violations_and_exits_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _tree(tmp_path, {"tools/reach.py": "def f(hub):\n    return hub._a\n"}, _ledger_text())
    code, out = _run(root, capsys=capsys)
    assert code == 1
    assert out.splitlines() == [
        "unlisted_private_access: private_access tools/reach.py::hub._a: "
        "1 occurrence(s) not allowed by the ledger",
        "private-access ledger: 1 violation(s)",
    ]


def test_a_missing_ledger_cannot_be_judged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = _run(tmp_path, capsys=capsys)
    assert code == 2
    assert out.startswith("private-access ledger cannot be judged: ledger_missing: ")


def test_the_check_flag_is_required() -> None:
    with pytest.raises(SystemExit) as stopped:
        TOOL.main([])
    assert stopped.value.code == 2


def test_the_script_entry_point_runs_main(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _tree(tmp_path, {}, _ledger_text())
    monkeypatch.setattr(sys, "argv", [str(TOOL_PATH), "--check", "--root", str(root)])
    with pytest.raises(SystemExit) as stopped:
        runpy.run_path(str(TOOL_PATH), run_name="__main__")
    assert stopped.value.code == 0
    assert "private-access ledger holds: 0 allowance(s), 0 exception(s)" in capsys.readouterr().out
