# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the documentation link check stays narrow and fail-closed
"""Hold ``link-check.yml`` to its triggers, its one exclusion and its fail settings.

The workflow checks every tracked Markdown file. Fleet's own blob links are read
from the checkout, other repositories' blob links from raw.githubusercontent.com,
and only links to Fleet's own workflow runs are excluded, because a private
repository's runs are unreachable anonymously. A link that still fails after
lychee's retries fails the job, and server errors are never accepted.
"""

from __future__ import annotations

import re
import shlex
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml
from tools import check_ci_contract as contract

ROOT = Path(__file__).parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "link-check.yml"
LYCHEE = "lycheeverse/lychee-action@e7477775783ea5526144ba13e8db5eec57747ce8"


def _workflow() -> dict[Any, Any]:
    loaded = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def _steps() -> list[dict[str, Any]]:
    steps = _workflow()["jobs"]["docs"]["steps"]
    assert isinstance(steps, list)
    return steps


def _lychee() -> dict[str, Any]:
    (step,) = [step for step in _steps() if str(step.get("uses", "")).startswith(LYCHEE)]
    return step


def _arguments() -> list[str]:
    return shlex.split(str(_lychee()["with"]["args"]))


def test_the_check_runs_on_documentation_changes_weekly_and_on_dispatch() -> None:
    triggers = _workflow()[True]
    paths = ["*.md", "**/*.md", "docs/**", ".github/workflows/link-check.yml"]
    assert triggers["push"] == {"branches": ["main"], "paths": paths}
    assert triggers["pull_request"] == {"paths": paths}
    assert [entry["cron"] for entry in triggers["schedule"]] == ["45 5 * * 1"]
    assert "workflow_dispatch" in triggers


def test_the_job_starts_under_the_egress_monitor_with_read_only_access() -> None:
    workflow = _workflow()
    assert workflow["permissions"] == {}
    assert workflow["jobs"]["docs"]["permissions"] == {"contents": "read"}
    first = _steps()[0]
    assert first["uses"].startswith("step-security/harden-runner@")
    assert first["with"] == {"egress-policy": "audit"}


def test_every_tracked_markdown_file_is_checked_and_a_failure_fails_the_job() -> None:
    settings = _lychee()["with"]
    assert settings["fail"] is True
    assert settings["failIfEmpty"] is True
    arguments = _arguments()
    assert arguments[-1] == "./**/*.md"
    assert "continue-on-error" not in _lychee()
    accepted = arguments[arguments.index("--accept") + 1].split(",")
    assert accepted == ["200", "204", "206", "301", "302", "303", "307", "308", "403", "429"]
    assert not [code for code in accepted if code.startswith("5")]


def test_only_fleet_workflow_runs_are_excluded() -> None:
    arguments = _arguments()
    excluded = [arguments[i + 1] for i, value in enumerate(arguments) if value == "--exclude"]
    assert excluded == [r"^https://github\.com/anulum/synapse-channel-fleet/actions/runs/"]
    assert re.match(excluded[0], "https://github.com/anulum/synapse-channel-fleet/actions/runs/1")
    assert not re.match(excluded[0], "https://github.com/anulum/synapse-channel/actions/runs/1")


def test_blob_links_resolve_to_the_checkout_or_to_raw_files() -> None:
    arguments = _arguments()
    remaps = [arguments[i + 1] for i, value in enumerate(arguments) if value == "--remap"]
    assert remaps == [
        r"https://github\.com/anulum/synapse-channel-fleet/blob/main/ "
        "file://${{ github.workspace }}/",
        r"^https://github\.com/([^/]+)/([^/]+)/blob/(.+)$ "
        "https://raw.githubusercontent.com/$1/$2/$3",
    ]


def test_the_report_is_kept_for_every_run() -> None:
    (upload,) = [step for step in _steps() if "upload-artifact@" in str(step.get("uses", ""))]
    assert upload["if"] == "always()"
    assert upload["with"]["path"] == _lychee()["with"]["output"]
    assert upload["with"]["if-no-files-found"] == "error"


CONTINUE_ON_ERROR = "          continue-on-error: true\n          fail: true\n"


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        (LYCHEE, "lycheeverse/lychee-action@v2", "immutable 40-hex pin"),
        ("          fail: true\n", CONTINUE_ON_ERROR, "forbidden"),
        ("--max-retries 5", "--max-retries 1", "missing required command"),
    ],
    ids=["mutable-pin", "continue-on-error", "retries"],
)
def test_the_workflow_contract_holds_the_link_check(
    tmp_path: Path, old: str, new: str, message: str
) -> None:
    root = tmp_path / "repo"
    shutil.copytree(ROOT / ".github" / "workflows", root / ".github" / "workflows")
    shutil.copytree(ROOT / ".clusterfuzzlite", root / ".clusterfuzzlite")
    contract.validate_ci_contract(root)
    copy = root / ".github" / "workflows" / "link-check.yml"
    text = copy.read_text(encoding="utf-8")
    assert text.count(old) == 1
    copy.write_text(text.replace(old, new), encoding="utf-8")
    with pytest.raises(contract.CIContractError, match=message):
        contract.validate_ci_contract(root)
