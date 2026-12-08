# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — every job that reaches the network starts under the egress monitor
"""Keep Harden-Runner, in egress audit mode, ahead of every networked step of every job.

The audit records each job's outbound connections. It is the first step of a
job, with two named exceptions that the shard contract fixes:

* ``ci.yml``'s ``quality`` aggregate first requires every mandatory result. That
  step only compares two environment values, so the monitor follows it and still
  precedes the checkout and every networked step.
* ``ci.yml``'s ``ci-gate`` has no permissions and one environment-only step, with
  no action and no checkout. Adding a third-party action there would add, not
  remove, attack surface, so it carries no monitor.

Two jobs guard the step: the native Windows job runs it only on Linux, and the
CodeQL analysis skips it on its self-hosted runner, where the monitor's agent is
not installed.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).parents[1]
WORKFLOW_DIR = ROOT / ".github" / "workflows"
HARDEN_RUNNER = "step-security/harden-runner@aebdcf6156ab6691adf63218240e476564a1ed4c"
UNMONITORED = {("ci.yml", "ci-gate")}
"""Jobs with no monitor: one environment-only step and no permissions."""
SECOND_STEP = {("ci.yml", "quality")}
"""Jobs whose first step is an environment-only gate that the monitor follows."""
GUARDED = {
    ("ci.yml", "native-windows-custody"): "runner.os == 'Linux'",
    ("codeql.yml", "analyze"): "runner.os == 'Linux' && runner.environment == 'github-hosted'",
}
"""Jobs whose monitor step runs only where the guard holds."""


def _jobs() -> dict[tuple[str, str], dict[str, Any]]:
    """Return every job that runs steps, keyed by ``(workflow, job)``."""
    jobs: dict[tuple[str, str], dict[str, Any]] = {}
    for path in sorted(WORKFLOW_DIR.glob("*.yml")):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        for name, job in document["jobs"].items():
            if "steps" in job:
                jobs[(path.name, name)] = job
    assert jobs, "no job with steps was found"
    return jobs


def _monitors(job: dict[str, Any]) -> list[tuple[int, dict[str, Any]]]:
    """Return the index and step of every Harden-Runner step in ``job``."""
    return [
        (index, step)
        for index, step in enumerate(job["steps"])
        if str(step.get("uses", "")).startswith("step-security/harden-runner@")
    ]


def test_every_monitored_job_runs_one_pinned_monitor_in_audit_mode() -> None:
    """Each job but the unmonitored gate has exactly one monitor, at the one pin."""
    for key, job in _jobs().items():
        monitors = _monitors(job)
        if key in UNMONITORED:
            assert monitors == [], key
            continue
        assert len(monitors) == 1, key
        _, step = monitors[0]
        assert step["uses"] == HARDEN_RUNNER, key
        assert step["with"] == {"egress-policy": "audit"}, key


def test_the_monitor_is_first_except_after_the_named_gate() -> None:
    """The monitor is step 0, or step 1 after the environment-only quality gate."""
    for key, job in _jobs().items():
        if key in UNMONITORED:
            continue
        ((index, _),) = _monitors(job)
        assert index == (1 if key in SECOND_STEP else 0), key


def test_the_quality_gate_stays_network_free_and_ahead_of_the_checkout() -> None:
    """Step 0 of quality uses no action, and the monitor precedes every action."""
    for key in SECOND_STEP:
        steps = _jobs()[key]["steps"]
        assert "uses" not in steps[0]
        assert set(steps[0]["env"]) == {"TEST_RESULT", "CHECK_RESULT"}
        assert steps[1]["uses"] == HARDEN_RUNNER
        later_actions = [str(step["uses"]) for step in steps[2:] if "uses" in step]
        assert later_actions and later_actions[0].startswith("actions/checkout@")


def test_the_unmonitored_gate_keeps_no_permissions_and_no_action() -> None:
    """The exception holds only while ci-gate stays a single, permissionless shell step."""
    for key in UNMONITORED:
        job = _jobs()[key]
        assert job["permissions"] == {}
        assert len(job["steps"]) == 1
        assert "uses" not in job["steps"][0]


def test_only_the_named_jobs_guard_the_monitor() -> None:
    """Exactly the two named jobs carry a guard, each with its exact expression."""
    found = {
        key: monitors[0][1].get("if")
        for key, job in _jobs().items()
        if (monitors := _monitors(job))
    }
    assert {key: guard for key, guard in found.items() if guard is not None} == GUARDED


def test_every_networked_job_is_named_or_monitored_unguarded() -> None:
    """The jobs outside the named sets are monitored at step 0 with no guard."""
    plain = set(_jobs()) - UNMONITORED - SECOND_STEP - set(GUARDED)
    assert plain, "no plain job was found"
    for key in plain:
        step = _jobs()[key]["steps"][0]
        assert step.get("uses") == HARDEN_RUNNER, key
        assert "if" not in step, key
