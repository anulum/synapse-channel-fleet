# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real two-hub replay of the cross-hub dependency-unblock ceremony
"""Exercise the shipped producer, consumer, and offline phases through real CLIs."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from synapse_channel.core.persistence import EventStore

from cross_hub_dependency_test_support import (
    ROOT,
    SCRIPT,
    assert_release_commit,
    event_rows,
    git_repo,
    live_args,
    offline_args,
    run,
    running_hub,
    stop_hub_process,
    wait_for_hub_ready,
)
from hang_guard import HANG_GUARD_SECONDS


def test_three_phase_replay_proves_exact_dependency_and_new_only_output(tmp_path: Path) -> None:
    """Run two secured hubs, then validate and race the offline publication."""
    repo = git_repo(tmp_path)
    token_file = tmp_path / "hub.token"
    token_file.write_text("cross-hub-test-token-77004f11\n", encoding="utf-8")
    token_file.chmod(0o600)
    producer_db = tmp_path / "hub-b.db"
    consumer_db = tmp_path / "hub-a.db"
    run_id = "cross-hub-real-replay"

    with (
        running_hub(tmp_path, hub_id="hub-b", db_path=producer_db, token_file=token_file) as b_uri,
        running_hub(tmp_path, hub_id="hub-a", db_path=consumer_db, token_file=token_file) as a_uri,
    ):
        producer = run(
            "producer",
            *live_args(
                uri=b_uri,
                db_path=producer_db,
                hub_id="hub-b",
                run_id=run_id,
                name="cross-hub/test-producer",
                repo=repo,
                claim_path="producer.txt",
                token_file=token_file,
            ),
        )
        assert producer.returncode == 0, producer.stderr
        assert "producer phase recorded" in producer.stdout

        consumer = run(
            "consumer",
            *live_args(
                uri=a_uri,
                db_path=consumer_db,
                hub_id="hub-a",
                run_id=run_id,
                name="cross-hub/test-consumer",
                repo=repo,
                claim_path="consumer.txt",
                token_file=token_file,
            ),
        )
        assert consumer.returncode == 0, consumer.stderr
        assert "consumer phase recorded" in consumer.stdout

        verdict_path = tmp_path / "verdict.json"
        offline = run(
            "offline",
            *offline_args(
                producer_db=producer_db,
                consumer_db=consumer_db,
                run_id=run_id,
                output=verdict_path,
            ),
        )
        assert offline.returncode == 0, offline.stderr
        assert "dependency unblock verified" in offline.stdout
        assert stat.S_IMODE(verdict_path.stat().st_mode) == 0o600

        verdict = json.loads(verdict_path.read_text(encoding="utf-8"))
        assert verdict["node"]["task_id"] == f"{run_id}.consumer"
        assert verdict["clock_skew"] == {
            "measurements": {"hub-a": 0.0, "hub-b": 0.0},
            "warnings": [],
        }
        dependency = [
            link
            for link in verdict["direct"]
            if link["relation"] == "federation" and link["basis"] == "dependency"
        ]
        assert len(dependency) == 1
        assert dependency[0]["node"]["task_id"] == f"{run_id}.producer"
        assert dependency[0]["node"]["kind"] == "release"

        assert event_rows(producer_db) == [
            ("ledger_task", f"{run_id}.producer", "open"),
            ("claim", f"{run_id}.producer", "claimed"),
            ("ledger_task", f"{run_id}.producer", "done"),
            ("release", f"{run_id}.producer", ""),
            ("idempotency", "", ""),
        ]
        assert event_rows(consumer_db) == [
            ("ledger_task", f"{run_id}.consumer", "open"),
            ("claim", f"{run_id}.consumer", "claimed"),
            ("release", f"{run_id}.consumer", ""),
            ("idempotency", "", ""),
        ]
        assert (
            assert_release_commit(
                producer_db, task_id=f"{run_id}.producer", owner="cross-hub/test-producer"
            )
            == 5
        )
        assert (
            assert_release_commit(
                consumer_db, task_id=f"{run_id}.consumer", owner="cross-hub/test-consumer"
            )
            == 4
        )

        real_ln = shutil.which("ln")
        assert real_ln is not None
        fake_bin = tmp_path / "fake-bin"
        fake_bin.mkdir()
        fake_ln = fake_bin / "ln"
        fake_ln.write_text(
            "#!/bin/sh\n"
            "for target; do :; done\n"
            "printf '%s' preserve >\"$target\"\n"
            f'exec {shlex.quote(real_ln)} "$@"\n',
            encoding="utf-8",
        )
        fake_ln.chmod(0o700)
        raced_path = tmp_path / "raced-verdict.json"
        environment = os.environ.copy()
        environment["PATH"] = f"{fake_bin}{os.pathsep}{environment.get('PATH', '')}"
        raced = run(
            "offline",
            *offline_args(
                producer_db=producer_db,
                consumer_db=consumer_db,
                run_id=run_id,
                output=raced_path,
            ),
            env=environment,
        )
        assert raced.returncode == 2
        assert "output path became unavailable" in raced.stderr
        assert raced_path.read_text(encoding="utf-8") == "preserve"


def test_consumer_before_producer_has_no_dependency_cause(tmp_path: Path) -> None:
    """Refuse a consumer claim whose producer did not precede it in merged time."""
    repo = git_repo(tmp_path)
    token_file = tmp_path / "hub.token"
    token_file.write_text("cross-hub-order-token-36be03de\n", encoding="utf-8")
    token_file.chmod(0o600)
    producer_db = tmp_path / "hub-b.db"
    consumer_db = tmp_path / "hub-a.db"
    run_id = "cross-hub-reversed-order"

    with (
        running_hub(tmp_path, hub_id="hub-b", db_path=producer_db, token_file=token_file) as b_uri,
        running_hub(tmp_path, hub_id="hub-a", db_path=consumer_db, token_file=token_file) as a_uri,
    ):
        consumer = run(
            "consumer",
            *live_args(
                uri=a_uri,
                db_path=consumer_db,
                hub_id="hub-a",
                run_id=run_id,
                name="cross-hub/reversed-consumer",
                repo=repo,
                claim_path="consumer.txt",
                token_file=token_file,
            ),
        )
        assert consumer.returncode == 0, consumer.stderr

        producer = run(
            "producer",
            *live_args(
                uri=b_uri,
                db_path=producer_db,
                hub_id="hub-b",
                run_id=run_id,
                name="cross-hub/reversed-producer",
                repo=repo,
                claim_path="producer.txt",
                token_file=token_file,
            ),
        )
        assert producer.returncode == 0, producer.stderr

        refused_path = tmp_path / "refused.json"
        refused = run(
            "offline",
            *offline_args(
                producer_db=producer_db,
                consumer_db=consumer_db,
                run_id=run_id,
                output=refused_path,
            ),
        )
        assert refused.returncode == 2
        assert "expected exactly one producer-release federation dependency" in refused.stderr
        assert not refused_path.exists()


def test_usage_token_clock_and_existing_output_guards_fail_before_query(tmp_path: Path) -> None:
    """Pin cheap parser and new-only-output refusals without starting a hub."""
    help_result = subprocess.run(
        ["bash", str(SCRIPT), "--help"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert help_result.returncode == 0
    for phase in ("producer", "consumer", "offline"):
        assert f"dependency_unblock.sh {phase}" in help_result.stdout

    raw_token = run("producer", "--token", "forbidden")
    assert raw_token.returncode == 2
    assert "raw --token is forbidden" in raw_token.stderr

    producer_db = tmp_path / "hub-b.db"
    consumer_db = tmp_path / "hub-a.db"
    EventStore(producer_db).close()
    EventStore(consumer_db).close()
    missing_skew = run(
        "offline",
        "--producer-db",
        str(producer_db),
        "--consumer-db",
        str(consumer_db),
        "--producer-hub",
        "hub-b",
        "--consumer-hub",
        "hub-a",
        "--run-id",
        "cross-hub-guards",
        "--out",
        str(tmp_path / "missing-skew.json"),
    )
    assert missing_skew.returncode == 2
    assert "exactly one --clock-skew for each named hub" in missing_skew.stderr

    protected = tmp_path / "protected.json"
    protected.write_text("preserve", encoding="utf-8")
    existing = run(
        "offline",
        *offline_args(
            producer_db=producer_db,
            consumer_db=consumer_db,
            run_id="cross-hub-guards",
            output=protected,
        ),
    )
    assert existing.returncode == 2
    assert "output path must not already exist" in existing.stderr
    assert protected.read_text(encoding="utf-8") == "preserve"


def test_hub_readiness_guard_exposes_early_refusal_timeout_and_sigkill_escalation(
    tmp_path: Path,
) -> None:
    """Fail immediately on hub startup refusals without retry and bound shutdown."""
    missing_token = tmp_path / "missing.token"
    context = running_hub(
        tmp_path,
        hub_id="hub-refused",
        db_path=tmp_path / "refused.db",
        token_file=missing_token,
    )
    with pytest.raises(AssertionError):
        context.__enter__()

    silent_log = tmp_path / "silent.log"
    silent_log.write_text("", encoding="utf-8")
    silent = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    try:
        with pytest.raises(AssertionError, match="did not emit ready signal"):
            wait_for_hub_ready(silent, silent_log, timeout=0.08)
    finally:
        stop_hub_process(silent)
    # Calling stop_hub_process on an already-stopped process is a no-op.
    stop_hub_process(silent)

    ignoring = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import signal, sys, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            "print('ready', flush=True); time.sleep(5)",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    assert ignoring.stdout is not None
    try:
        assert ignoring.stdout.readline().strip() == "ready"
        stop_hub_process(ignoring, wait_timeout=0.05)
        assert ignoring.poll() is not None
    finally:
        ignoring.stdout.close()
