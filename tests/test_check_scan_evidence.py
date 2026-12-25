# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — every scan is clean, a finding, or a scan that did not finish
"""Hold ``tools/check_scan_evidence.py`` and ``tools/record_scan.sh`` to their contract.

Each case writes the evidence one security job would leave (native reports, exit
statuses and the OSV-Scanner log) for a small checkout with three locks, then
changes one piece and checks how that scan is classified. The reports have the
shapes the pinned scanners write; a status that disagrees with its report, a
report that names too few pins, or a missing file is never clean.
"""

from __future__ import annotations

import json
import re
import runpy
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml
from tools import check_scan_evidence as scans

ROOT = Path(__file__).resolve().parents[1]
RECORD = ROOT / "tools" / "record_scan.sh"
TOOLS_LOCK = (
    "# a lock\n"
    "alpha==1.0 \\\n    --hash=sha256:" + "a" * 64 + "\n"
    "beta-pkg==2.0.1 ; python_version >= '3' \\\n    --hash=sha256:" + "b" * 64 + "\n"
    "    # via alpha\n"
    "gamma==3.0 ; sys_platform == 'no-such-platform' \\\n    --hash=sha256:" + "c" * 64 + "\n"
)
SEMGREP_LOCK = "delta==4.0 \\\n    --hash=sha256:" + "d" * 64 + "\n"
APPLIED = [("alpha", "1.0"), ("Beta_Pkg", "2.0.1")]
FINDING = {"id": "GHSA-0000-0000-0000", "fix_versions": [], "aliases": [], "description": "x"}


def _write(directory: Path, name: str, status: int, report: object) -> None:
    (directory / f"{name}.exit").write_text(f"{status}\n", encoding="utf-8")
    (directory / f"{name}.json").write_text(json.dumps(report), encoding="utf-8")


def _audit(pins: list[tuple[str, str]], vulns: list[object] | None = None) -> object:
    return {
        "dependencies": [
            {"name": name, "version": version, "vulns": vulns if index == 0 and vulns else []}
            for index, (name, version) in enumerate(pins)
        ],
        "fixes": [],
    }


def _checkout(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "checkout"
    locks = root / ".github" / "requirements"
    locks.mkdir(parents=True)
    (locks / "requirements-tools.txt").write_text(TOOLS_LOCK, encoding="utf-8")
    (locks / "requirements-semgrep.txt").write_text(SEMGREP_LOCK, encoding="utf-8")
    (root / "pylock.toml").write_text(
        'lock-version = "1.0"\n[[packages]]\nname = "alpha"\nversion = "1.0"\n',
        encoding="utf-8",
    )
    evidence = root / "scan-evidence"
    evidence.mkdir()
    bandit = {"errors": [], "results": [], "metrics": {"_totals": {}, "src/a.py": {}}}
    _write(evidence, "bandit", 0, bandit)
    _write(evidence, "actionlint", 0, None)
    _write(evidence, "zizmor", 0, [])
    _write(evidence, "gitleaks", 0, [])
    _write(evidence, "hadolint", 0, [])
    _write(evidence, "pip-audit-requirements-tools", 0, _audit(APPLIED))
    _write(evidence, "pip-audit-requirements-semgrep", 0, _audit([("delta", "4.0")]))
    _write(evidence, "osv-scanner", 0, {"results": [], "experimental_config": {}})
    (evidence / "osv-scanner.log").write_text(
        f"Scanned {locks}/requirements-tools.txt file and found 3 packages\n"
        f"Scanned {locks}/requirements-semgrep.txt file and found 1 package\n"
        f"Scanned {root}/pylock.toml file and found 1 package\n"
        f"Scanned {root}/web/package-lock.json file and found 9 packages\n"
        "End status: 0 dirs visited\n",
        encoding="utf-8",
    )
    return root, evidence


def _states(root: Path, evidence: Path) -> dict[str, str]:
    return scans.summarise(evidence, root)


def test_complete_clean_evidence_passes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Every scan clean, the states printed and kept, and the gate open."""
    root, evidence = _checkout(tmp_path)
    assert scans.main(["--directory", str(evidence), "--root", str(root)]) == 0
    kept = json.loads((evidence / "scan-states.json").read_text(encoding="utf-8"))
    assert kept == dict.fromkeys(
        [
            "actionlint",
            "bandit",
            "gitleaks",
            "hadolint",
            "osv-scanner",
            "pip-audit-requirements-semgrep",
            "pip-audit-requirements-tools",
            "zizmor",
        ],
        "clean",
    )
    assert "pip-audit-requirements-tools: clean" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("name", "status", "report", "state"),
    [
        (
            "bandit",
            1,
            {"errors": [], "results": [{}], "metrics": {"_totals": {}, "a": {}}},
            "findings",
        ),
        (
            "bandit",
            0,
            {"errors": [], "results": [{}], "metrics": {"_totals": {}, "a": {}}},
            "did-not-run",
        ),
        (
            "bandit",
            2,
            {"errors": [], "results": [], "metrics": {"_totals": {}, "a": {}}},
            "did-not-run",
        ),
        (
            "bandit",
            0,
            {"errors": [{}], "results": [], "metrics": {"_totals": {}, "a": {}}},
            "did-not-run",
        ),
        ("bandit", 0, {"errors": [], "results": [], "metrics": {"_totals": {}}}, "did-not-run"),
        ("bandit", 0, {"errors": [], "results": [], "metrics": {"a": {}, "b": {}}}, "did-not-run"),
        (
            "bandit",
            0,
            {"errors": [], "results": "none", "metrics": {"_totals": {}, "a": {}}},
            "did-not-run",
        ),
        ("bandit", 0, [], "did-not-run"),
        ("actionlint", 1, [{"message": "x"}], "findings"),
        ("actionlint", 1, None, "did-not-run"),
        ("zizmor", 13, [{"ident": "artipacked"}], "findings"),
        ("zizmor", 1, [{"ident": "artipacked"}], "did-not-run"),
        ("zizmor", 0, None, "did-not-run"),
        ("zizmor", 0, [1], "did-not-run"),
        ("gitleaks", 1, [{"RuleID": "x"}], "findings"),
        ("gitleaks", 0, {}, "did-not-run"),
        ("hadolint", 1, [{"code": "DL3008", "level": "warning"}], "findings"),
        ("hadolint", 1, [], "did-not-run"),
        ("hadolint", 0, None, "did-not-run"),
    ],
)
def test_a_source_scan_is_classified_from_its_status_and_report(
    tmp_path: Path, name: str, status: int, report: object, state: str
) -> None:
    """A finding needs the finding status and a finding; anything inconsistent did not run."""
    root, evidence = _checkout(tmp_path)
    _write(evidence, name, status, report)
    assert _states(root, evidence)[name] == state
    assert scans.main(["--directory", str(evidence), "--root", str(root)]) == 1


@pytest.mark.parametrize(
    ("damage", "content"),
    [("exit", "zero\n"), ("exit", ""), ("json", '{"errors": [], "errors": []}'), ("json", "{")],
    ids=["word-status", "empty-status", "duplicate-key", "truncated-report"],
)
def test_unreadable_evidence_did_not_run(tmp_path: Path, damage: str, content: str) -> None:
    """A status that is not a number, or a report that is not one JSON object, is incomplete."""
    root, evidence = _checkout(tmp_path)
    (evidence / f"bandit.{damage}").write_text(content, encoding="utf-8")
    assert _states(root, evidence)["bandit"] == "did-not-run"


@pytest.mark.parametrize("missing", ["exit", "json"])
def test_missing_evidence_did_not_run(tmp_path: Path, missing: str) -> None:
    """A scanner that left no status or no report did not finish."""
    root, evidence = _checkout(tmp_path)
    (evidence / f"zizmor.{missing}").unlink()
    assert _states(root, evidence)["zizmor"] == "did-not-run"


@pytest.mark.parametrize(
    ("status", "report", "state"),
    [
        (1, _audit(APPLIED, [FINDING]), "findings"),
        (0, _audit(APPLIED, [FINDING]), "did-not-run"),
        (0, _audit(APPLIED[:1]), "did-not-run"),
        (0, _audit([*APPLIED, ("gamma", "3.0")]), "did-not-run"),
        (0, _audit([("alpha", "1.1"), APPLIED[1]]), "did-not-run"),
        (0, {"dependencies": [{"name": "alpha", "skip_reason": "x"}], "fixes": []}, "did-not-run"),
        (
            0,
            {"dependencies": [{"name": 1, "version": "1.0", "vulns": []}], "fixes": []},
            "did-not-run",
        ),
        (
            0,
            {"dependencies": [{"name": "alpha", "version": "x y", "vulns": []}], "fixes": []},
            "did-not-run",
        ),
        (0, {"dependencies": [], "fixes": [{}]}, "did-not-run"),
        (0, {"dependencies": [], "fixes": [], "extra": 1}, "did-not-run"),
        (0, {"dependencies": {}, "fixes": []}, "did-not-run"),
    ],
    ids=[
        "finding",
        "finding-with-clean-status",
        "pin-left-out",
        "off-runner-pin-audited",
        "other-version",
        "skipped",
        "name-not-text",
        "invalid-version",
        "fix-applied",
        "unknown-key",
        "dependencies-not-a-list",
    ],
)
def test_a_lock_audit_must_name_exactly_the_pins_that_apply(
    tmp_path: Path, status: int, report: object, state: str
) -> None:
    """The audit covers each pin whose marker holds here, by normalised name and version."""
    root, evidence = _checkout(tmp_path)
    _write(evidence, "pip-audit-requirements-tools", status, report)
    assert _states(root, evidence)["pip-audit-requirements-tools"] == state


def test_a_lock_without_an_audit_did_not_run(tmp_path: Path) -> None:
    """A committed lock nobody audited fails the gate, so a new lock cannot slip past it."""
    root, evidence = _checkout(tmp_path)
    (root / ".github" / "requirements" / "requirements-new.txt").write_text(
        SEMGREP_LOCK, encoding="utf-8"
    )
    states = _states(root, evidence)
    assert states["pip-audit-requirements-new"] == "did-not-run"
    assert states["osv-scanner"] == "did-not-run"


@pytest.mark.parametrize(
    ("status", "report", "log", "state"),
    [
        (
            1,
            {"results": [{"packages": [{"vulnerabilities": [{"id": "x"}]}]}]},
            "Scanned {locks}/requirements-tools.txt file and found 3 packages\n",
            "findings",
        ),
        (
            0,
            {"results": []},
            "Scanned {locks}/requirements-tools.txt file and found 2 packages\n",
            "did-not-run",
        ),
        (
            0,
            {"results": []},
            "Scanned {root}/other/requirements-tools.txt file and found 3 packages\n",
            "did-not-run",
        ),
        (0, {"results": []}, "", "did-not-run"),
        (
            0,
            {"results": [{"packages": [{}]}]},
            "Scanned {locks}/requirements-tools.txt file and found 3 packages\n",
            "clean",
        ),
        (
            1,
            {"results": []},
            "Scanned {locks}/requirements-tools.txt file and found 3 packages\n",
            "did-not-run",
        ),
        (
            0,
            {"experimental_config": {}},
            "Scanned {locks}/requirements-tools.txt file and found 3 packages\n",
            "did-not-run",
        ),
        (
            0,
            [],
            "Scanned {locks}/requirements-tools.txt file and found 3 packages\n",
            "did-not-run",
        ),
        (
            0,
            {"results": [{"packages": "none"}]},
            "Scanned {locks}/requirements-tools.txt file and found 3 packages\n",
            "did-not-run",
        ),
    ],
    ids=[
        "finding",
        "pins-short",
        "other-directory",
        "no-log-line",
        "package-without-vulnerabilities",
        "status-without-finding",
        "no-results",
        "not-an-object",
        "packages-not-a-list",
    ],
)
def test_osv_scanner_must_read_every_lock_it_scans(
    tmp_path: Path, status: int, report: object, log: str, state: str
) -> None:
    """Its log must show each lock read with all its pins, Windows-only ones included."""
    root, evidence = _checkout(tmp_path)
    _write(evidence, "osv-scanner", status, report)
    locks = root / ".github" / "requirements"
    log = log.format(locks=locks, root=root)
    (evidence / "osv-scanner.log").write_text(
        log
        + f"Scanned {locks}/requirements-semgrep.txt file and found 1 package\n"
        + f"Scanned {root}/pylock.toml file and found 1 package\n",
        encoding="utf-8",
    )
    assert _states(root, evidence)["osv-scanner"] == state


def test_osv_scanner_must_read_the_semgrep_lock_too(tmp_path: Path) -> None:
    """No lock is exempt: a scan that leaves Semgrep's own lock out did not run."""
    root, evidence = _checkout(tmp_path)
    assert _states(root, evidence)["osv-scanner"] == "clean"
    log = evidence / "osv-scanner.log"
    lines = [line for line in log.read_text().splitlines() if "requirements-semgrep" not in line]
    log.write_text("\n".join(lines) + "\n")
    assert _states(root, evidence)["osv-scanner"] == "did-not-run"


@pytest.mark.parametrize("receipt", ["", "Scanned {root}/pylock.toml file and found 2 packages\n"])
def test_osv_scanner_must_read_the_exported_python_lock(tmp_path: Path, receipt: str) -> None:
    """Missing or incomplete coverage of the committed PEP 751 lock fails the gate."""
    root, evidence = _checkout(tmp_path)
    log = evidence / "osv-scanner.log"
    lines = [line for line in log.read_text().splitlines() if "pylock.toml" not in line]
    log.write_text("\n".join(lines) + "\n" + receipt.format(root=root))
    assert _states(root, evidence)["osv-scanner"] == "did-not-run"


def test_empty_python_lock_is_incomplete(tmp_path: Path) -> None:
    """An empty export cannot qualify the Python package audit."""
    root, evidence = _checkout(tmp_path)
    (root / "pylock.toml").write_text('lock-version = "1.0"\npackages = []\n')
    assert _states(root, evidence)["locks"] == "did-not-run"


def test_committed_python_lock_matches_the_test_environment() -> None:
    """Read the actual lock files and require the same resolved package versions."""
    exported = tomllib.loads((ROOT / "pylock.toml").read_text())
    legacy = scans.lock_pins(ROOT / ".github/requirements/requirements-test.txt")
    assert exported["lock-version"] == "1.0"
    assert {(p["name"], p["version"]) for p in exported["packages"]} == {
        (name, str(version)) for name, version, _ in legacy
    }


def test_osv_scanner_without_its_log_did_not_run(tmp_path: Path) -> None:
    """Without the log nothing shows which locks were read, so the scan is incomplete."""
    root, evidence = _checkout(tmp_path)
    (evidence / "osv-scanner.log").unlink()
    assert _states(root, evidence)["osv-scanner"] == "did-not-run"


@pytest.mark.parametrize(
    "lock",
    [
        "alpha==1.0 \\\nalpha==1.1 \\\n",
        "alpha==1.0 ; python_version < '4' \\\nalpha==1.1 \\\n",
        "alpha==1.0 ; os_name == 'nt' \\\nalpha==1.0 ; os_name != 'nt' \\\n",
        "alpha==1.0 ; python_version < '4' \\\nalpha==1.1 ; python_version > '3' \\\n",
        "alpha==1.0+++ \\\n",
        "alpha==1.0 ; os_name === 'x' \\\n",
        None,
    ],
    ids=[
        "pinned-twice",
        "second-pin-for-every-environment",
        "same-version-twice",
        "both-pins-apply-here",
        "invalid-version",
        "invalid-marker",
        "no-lock",
    ],
)
def test_unreadable_locks_did_not_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], lock: str | None
) -> None:
    """A lock that cannot be read as pins stops the lock audits as incomplete."""
    root, evidence = _checkout(tmp_path)
    locks = root / ".github" / "requirements"
    for path in locks.iterdir():
        path.unlink()
    if lock is not None:
        (locks / "requirements-bad.txt").write_text(lock, encoding="utf-8")
    states = _states(root, evidence)
    assert states["locks"] == "did-not-run"
    assert states["bandit"] == "clean"
    assert "cannot read the locks" in capsys.readouterr().err


def test_a_package_pinned_once_per_python_range_is_audited_for_this_one(tmp_path: Path) -> None:
    """The audit of this environment has to name the one pin that applies in it."""
    root, evidence = _checkout(tmp_path)
    locks = root / ".github" / "requirements"
    for path in locks.iterdir():
        path.unlink()
    (locks / "requirements-split.txt").write_text(
        "alpha==1.0 ; python_version < '3' \\\nalpha==1.1 ; python_version >= '3' \\\n",
        encoding="utf-8",
    )
    report = evidence / "pip-audit-requirements-split.json"
    (evidence / "pip-audit-requirements-split.exit").write_text("0\n", encoding="utf-8")
    for version, state in (("1.1", "clean"), ("1.0", "did-not-run")):
        dependency = {"name": "alpha", "version": version, "vulns": []}
        report.write_text(json.dumps({"dependencies": [dependency], "fixes": []}), encoding="utf-8")
        assert _states(root, evidence)["pip-audit-requirements-split"] == state


def test_every_committed_lock_reads_as_its_pins() -> None:
    """Each live lock yields one entry per pin line, markers kept."""
    locks = sorted((ROOT / ".github" / "requirements").glob("*.txt"))
    assert {lock.name for lock in locks} >= {
        "requirements-tools.txt",
        "requirements-test.txt",
        "requirements-docs.txt",
        "requirements-core-nminus1.txt",
        "requirements-semgrep.txt",
    }
    for lock in locks:
        text = lock.read_text(encoding="utf-8")
        pins = scans.lock_pins(lock)
        assert len(pins) == len(re.findall(r"^[A-Za-z0-9][A-Za-z0-9._-]*==", text, re.M))
    tools_lock = ROOT / ".github" / "requirements" / "requirements-tools.txt"
    markers = {name: marker for name, _, marker in scans.lock_pins(tools_lock)}
    assert markers["colorama"] is not None
    assert markers["packaging"] is None


def test_states_that_cannot_be_kept_fail(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """When the states file cannot be written the gate fails rather than pass silently."""
    root, evidence = _checkout(tmp_path)
    (evidence / "scan-states.json").mkdir()
    assert scans.main(["--directory", str(evidence), "--root", str(root)]) == 1
    assert "cannot keep the states" in capsys.readouterr().err


def test_the_script_entry_point_runs_main(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run as a script, the module exits with ``main``'s status."""
    root, evidence = _checkout(tmp_path)
    monkeypatch.setattr(
        sys, "argv", ["check_scan_evidence.py", "--directory", str(evidence), "--root", str(root)]
    )
    with pytest.raises(SystemExit) as stopped:
        runpy.run_path(str(ROOT / "tools" / "check_scan_evidence.py"), run_name="__main__")
    assert stopped.value.code == 0


def _record(tmp_path: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # fixed test-only script under test, list form
        [str(RECORD), *arguments], cwd=tmp_path, capture_output=True, text=True, check=False
    )


@pytest.mark.parametrize("status", [0, 1, 13])
def test_record_scan_keeps_and_returns_the_scanner_status(tmp_path: Path, status: int) -> None:
    """The scanner's status is written beside its report and passed on unchanged."""
    done = _record(tmp_path, "zizmor", "sh", "-c", f"printf report; exit {status}")
    assert done.returncode == status
    assert done.stdout == "report"
    assert (tmp_path / "scan-evidence" / "zizmor.exit").read_text(encoding="utf-8") == f"{status}\n"


def test_record_scan_records_a_scanner_that_cannot_start(tmp_path: Path) -> None:
    """A missing executable is recorded as its shell status, which no report can make clean."""
    done = _record(tmp_path, "gitleaks", "no-such-scanner-executable")
    assert done.returncode == 127
    assert (tmp_path / "scan-evidence" / "gitleaks.exit").read_text(encoding="utf-8") == "127\n"


@pytest.mark.parametrize(
    "arguments", [(), ("bandit",), ("Bandit", "true"), ("../x", "true"), ("-x", "true")]
)
def test_record_scan_refuses_a_bad_invocation(tmp_path: Path, arguments: tuple[str, ...]) -> None:
    """No command, or a name that could escape the evidence directory, is a usage error."""
    done = _record(tmp_path, *arguments)
    assert done.returncode == 2
    assert "usage:" in done.stderr
    assert not (tmp_path / "scan-evidence").exists()


def test_every_lock_has_its_audit_step_in_the_security_job() -> None:
    """Each committed lock is audited under the evidence name the classifier expects."""
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "security-audit.yml").read_text())
    runs = [
        " ".join(str(step.get("run", "")).split()) for step in workflow["jobs"]["scans"]["steps"]
    ]
    for lock in sorted((ROOT / ".github" / "requirements").glob("*.txt")):
        name = f"pip-audit-{lock.stem}"
        matching = [
            run
            for run in runs
            if run.startswith(f"tools/record_scan.sh {name} pip-audit ")
            and f" -r .github/requirements/{lock.name} " in run
            and run.endswith(f" --format json --output scan-evidence/{name}.json")
        ]
        assert len(matching) == 1, lock.name
        assert "--disable-pip --no-deps" in matching[0]
