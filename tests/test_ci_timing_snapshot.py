# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — package timing cache selection tests
"""Exercise the shipped timing-cache commands in a real checkout."""

from __future__ import annotations

import os
import subprocess
from hashlib import sha256
from pathlib import Path
from shutil import copyfile

import pytest
import yaml
from tools.ci_shard_schedule import load_snapshot

from hang_guard import HANG_GUARD_SECONDS

ROOT = Path(__file__).parents[1]


TIMING_KEY = "fleet-ci-junit-v1-main-401-1"
COLD_KEY = "fleet-ci-junit-v1-fc11-cold-402-1"
BASELINE = ROOT / ".github/ci-shard-baseline.json"


def _run_timing_step(
    workspace: Path, step: str, environment: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    steps = workflow["jobs"]["timings"]["steps"]
    command = next(item["run"] for item in steps if item.get("name") == step)
    assert isinstance(command, str)
    script = workspace / "tools/ci_timing_snapshot.sh"
    script.parent.mkdir(exist_ok=True)
    copyfile(ROOT / "tools/ci_timing_snapshot.sh", script)
    return subprocess.run(
        ["bash", "-c", command],
        cwd=workspace,
        env=os.environ | environment,
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )


@pytest.fixture
def timing_dispatch() -> dict[str, str]:
    """Name the exact checked-out source and the inputs supplied by the runner."""
    git = ["git", "-C", str(ROOT)]
    head = subprocess.check_output(
        [*git, "rev-parse", "HEAD"], text=True, timeout=HANG_GUARD_SECONDS
    ).strip()
    return {
        "GIT_DIR": subprocess.check_output(
            [*git, "rev-parse", "--absolute-git-dir"], text=True, timeout=HANG_GUARD_SECONDS
        ).strip(),
        "GITHUB_SHA": head,
        "MEASUREMENT_SHA": head,
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_RUN_ID": "402",
        "GITHUB_RUN_ATTEMPT": "1",
        "PACKAGE_SHARDS": "2",
        "TIMING_HISTORY": "cold",
        "WARM_RUN_ATTEMPT": "",
        "WARM_SHA256": "",
    }


@pytest.mark.parametrize(
    ("event", "mode", "key", "prefix"),
    [
        ("push", "", "fleet-ci-junit-v1-lookup-402-1", "fleet-ci-junit-v1-main-"),
        ("pull_request", "", "fleet-ci-junit-v1-lookup-402-1", "fleet-ci-junit-v1-main-"),
        ("workflow_dispatch", "cold", COLD_KEY, ""),
        ("workflow_dispatch", "warm", TIMING_KEY, ""),
    ],
)
def test_workflow_requests_only_the_selected_timing_cache(
    tmp_path: Path, timing_dispatch: dict[str, str], event: str, mode: str, key: str, prefix: str
) -> None:
    """Exercise the shipped lookup command with ordinary and measured runner inputs."""
    output = tmp_path / "output"
    env = timing_dispatch | {
        "GITHUB_EVENT_NAME": event,
        "GITHUB_OUTPUT": str(output),
        "TIMING_HISTORY": mode,
    }
    if mode == "warm":
        env.update(WARM_RUN_ATTEMPT="401-1", WARM_SHA256=sha256(BASELINE.read_bytes()).hexdigest())
    result = _run_timing_step(tmp_path, "Choose package timing cache key", env)
    assert result.returncode == 0, result.stderr
    assert output.read_text() == f"key={key}\nrestore_prefix={prefix}\n"


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"GITHUB_REF": "refs/heads/other"}, "require main"),
        ({"MEASUREMENT_SHA": "0" * 40}, "require the reviewed main commit SHA"),
        ({"MEASUREMENT_SHA": "main"}, "require the reviewed main commit SHA"),
        ({"PACKAGE_SHARDS": "4"}, "require two shards"),
        ({"WARM_RUN_ATTEMPT": "401-1"}, "require empty warm inputs"),
        ({"TIMING_HISTORY": "warm", "WARM_RUN_ATTEMPT": "401-1"}, "require an exact run"),
        ({"TIMING_HISTORY": "warm", "WARM_RUN_ATTEMPT": "401-*"}, "require an exact run"),
        ({"TIMING_HISTORY": "other"}, "Select cold or warm"),
        (
            {"TIMING_HISTORY": "warm", "WARM_RUN_ATTEMPT": "401-*", "WARM_SHA256": "a" * 64},
            "require an exact run",
        ),
        (
            {"GITHUB_SHA": "A" * 40, "MEASUREMENT_SHA": "A" * 40},
            "require the reviewed main commit SHA",
        ),
    ],
)
def test_workflow_rejects_unqualified_timing_cache_requests(
    tmp_path: Path, timing_dispatch: dict[str, str], changes: dict[str, str], error: str
) -> None:
    """Refuse unsupported refs, counts, or unpinned warm keys before cache lookup."""
    output = tmp_path / "output"
    result = _run_timing_step(
        tmp_path,
        "Choose package timing cache key",
        timing_dispatch | changes | {"GITHUB_OUTPUT": str(output)},
    )
    assert result.returncode == 1
    assert error in result.stderr
    assert not output.exists()


@pytest.mark.parametrize("mode", ["cold", "warm"])
def test_workflow_records_exact_snapshot_for_both_timing_modes(
    tmp_path: Path, timing_dispatch: dict[str, str], mode: str
) -> None:
    """Bind the committed blob on a cold miss and prove the exact file on a warm hit."""
    snapshot = tmp_path / "timing-cache/timings.json"
    expected = BASELINE.read_bytes()
    if mode == "warm":
        expected += b"\n"
        snapshot.parent.mkdir()
        snapshot.write_bytes(expected)
    key = TIMING_KEY if mode == "warm" else COLD_KEY
    env = timing_dispatch | {
        "TIMING_HISTORY": mode,
        "WARM_SHA256": sha256(expected).hexdigest() if mode == "warm" else "",
        "TIMING_CACHE_KEY": key,
        "TIMING_CACHE_PRIMARY_KEY": key,
        "TIMING_CACHE_MATCHED_KEY": key if mode == "warm" else "",
        "TIMING_CACHE_HIT": "true" if mode == "warm" else "",
    }
    result = _run_timing_step(tmp_path, "Select package timing snapshot", env)
    assert result.returncode == 0, result.stderr
    assert snapshot.read_bytes() == expected
    assert set(load_snapshot(snapshot)[1]) == {"3.11", "3.12", "3.13"}
    receipt = dict(
        field.split("=", 1)
        for field in (tmp_path / "shard-plan/timing-source.txt").read_text().splitlines()
    )
    assert receipt == {
        "mode": mode,
        "source_sha": env["GITHUB_SHA"],
        "run_id": env["GITHUB_RUN_ID"],
        "run_attempt": env["GITHUB_RUN_ATTEMPT"],
        "requested_key": key,
        "matched_key": env["TIMING_CACHE_MATCHED_KEY"],
        "cache_hit": env["TIMING_CACHE_HIT"],
        "sha256": sha256(expected).hexdigest(),
    }


@pytest.mark.parametrize(
    ("mode", "local_file", "matched", "hit", "primary", "error"),
    [
        ("cold", "missing", "", "", "", "did not use the requested"),
        ("cold", "missing", COLD_KEY + "-partial", "false", COLD_KEY, "restored an entry"),
        ("cold", "ordinary", "", "", COLD_KEY, "restored an entry"),
        ("cold", "symlink", "", "", COLD_KEY, "Unexpected symbolic link"),
        ("warm", "ordinary", TIMING_KEY + "-partial", "false", TIMING_KEY, "requires an exact hit"),
        ("warm", "missing", TIMING_KEY, "true", TIMING_KEY, "requires an exact hit"),
        ("warm", "changed", TIMING_KEY, "true", TIMING_KEY, "differs from the pinned digest"),
        ("warm", "ordinary", TIMING_KEY + "-other", "true", TIMING_KEY, "requires an exact hit"),
        ("warm", "ordinary", TIMING_KEY, "false", TIMING_KEY, "requires an exact hit"),
        ("cold", "missing", "", "true", COLD_KEY, "restored an entry"),
    ],
)
def test_workflow_refuses_mismatched_or_unsafe_timing_cache_results(
    tmp_path: Path,
    timing_dispatch: dict[str, str],
    mode: str,
    local_file: str,
    matched: str,
    hit: str,
    primary: str,
    error: str,
) -> None:
    """Ensure a lookup mismatch or unsafe snapshot never reaches the planner."""
    snapshot = tmp_path / "timing-cache/timings.json"
    snapshot.parent.mkdir()
    if local_file == "ordinary":
        copyfile(BASELINE, snapshot)
    if local_file == "changed":
        snapshot.write_bytes(BASELINE.read_bytes() + b"\n")
    if local_file == "symlink":
        snapshot.symlink_to(tmp_path / "missing.json")
    result = _run_timing_step(
        tmp_path,
        "Select package timing snapshot",
        timing_dispatch
        | {
            "TIMING_HISTORY": mode,
            "WARM_SHA256": sha256(BASELINE.read_bytes()).hexdigest(),
            "TIMING_CACHE_KEY": TIMING_KEY if mode == "warm" else COLD_KEY,
            "TIMING_CACHE_PRIMARY_KEY": primary,
            "TIMING_CACHE_MATCHED_KEY": matched,
            "TIMING_CACHE_HIT": hit,
        },
    )
    assert result.returncode == 1
    assert error in result.stderr
    assert not (tmp_path / "shard-plan/timing-source.txt").exists()


@pytest.mark.parametrize("cache_state", ["missing", "restored", "dangling"])
def test_workflow_selects_baseline_only_with_no_restored_path(
    tmp_path: Path, cache_state: str
) -> None:
    """Run the shipped snapshot selection with real files and a dangling symlink."""
    baseline = BASELINE
    workspace_baseline = tmp_path / ".github" / baseline.name
    workspace_baseline.parent.mkdir()
    copyfile(baseline, workspace_baseline)
    restored = tmp_path / "timing-cache/timings.json"
    restored.parent.mkdir()
    prior_history = b'{"format":1,"interpreters":{"3.12":{"tests/test_ci_shard_workflow.py":1}}}'
    if cache_state == "restored":
        restored.write_bytes(prior_history)
    if cache_state == "dangling":
        restored.symlink_to(tmp_path / "missing.json")

    result = _run_timing_step(
        tmp_path, "Select package timing snapshot", {"GITHUB_EVENT_NAME": "push"}
    )
    assert result.returncode == 0, result.stderr

    if cache_state == "missing":
        assert restored.read_bytes() == baseline.read_bytes()
        _, profiles = load_snapshot(restored)
        assert set(profiles) == {"3.11", "3.12", "3.13"}
        assert all(profiles.values())
        assert "using the committed package baseline" in result.stdout
    elif cache_state == "restored":
        assert restored.read_bytes() == prior_history
        assert not result.stdout
    else:
        assert restored.is_symlink()
        assert not result.stdout
        with pytest.raises(ValueError, match="ordinary file"):
            load_snapshot(restored)
