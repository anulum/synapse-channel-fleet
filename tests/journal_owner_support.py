# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real foreign-owner metadata refusal in an isolated container
"""Qualify public ownership guards using private tmpfs objects and an ordinary UID."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import signal
import subprocess
import sysconfig
import uuid
from pathlib import Path

from coverage import Coverage, CoverageData

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet import journal_atomic

_IMAGE = "python@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"
_WORKER = r"""
import base64, hashlib, importlib, json, os, stat, sys
from pathlib import Path
uid, gid, operation = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
state = Path('/proof/state')
state.mkdir(mode=0o700)
file = state / 'foreign-file'
file.write_bytes(b'protected')
file.chmod(0o666 if operation == 'append' else 0o644)
directory = state / 'foreign-directory'
directory.mkdir(mode=0o755)
directory.chmod(0o755)
assert file.stat().st_uid == directory.stat().st_uid == 0
if operation in {'status', 'status-lock'}:
    os.seteuid(uid)
    try:
        importlib.invalidate_caches()
        from synapse_fleet.claim_forward_status import record_forward_metrics, FORWARD_STATUS_NAME
    finally:
        os.seteuid(0)
    delta = dict.fromkeys(
        ['forwarded', 'granted', 'denied', 'failed', 'retries', 'deduplicated'], 0)
    delta['forwarded'] = 3
    counters = state / 'counter-state'
    expected = record_forward_metrics(counters, delta, clock=lambda: 1.0)
    status_file = counters / FORWARD_STATUS_NAME
    lock_file = counters / '.claim-forward-status.lock'
    foreign = status_file if operation == 'status' else lock_file
    ordinary = lock_file if operation == 'status' else status_file
    original_status = status_file.read_bytes()
    original_foreign = foreign.read_bytes()
    foreign.chmod(0o644 if operation == 'status' else 0o666)
    os.chown(ordinary, uid, gid)
    os.chown(counters, uid, gid)
os.chown(state, uid, gid)
os.setgroups([])
os.setgid(gid)
os.setuid(uid)
assert os.geteuid() == uid != 0
importlib.invalidate_caches()
status = Path('/proc/self/status').read_text()
fields = dict(line.split(':', 1) for line in status.splitlines() if ':' in line)
assert int(fields['CapEff'].strip(),16) == 0
assert fields['NoNewPrivs'].strip() == '1'
from coverage import Coverage
modules = ['journal_atomic', 'journal_storage'] if operation == 'append' else ['journal_atomic']
if operation in {'status', 'status-lock'}:modules = ['journal_atomic', 'claim_forward_status']
coverage = Coverage(data_file=str(state / '.owner-coverage'), branch=True,
                    source=['synapse_fleet.' + name for name in modules])
coverage.start()
from synapse_fleet.journal_atomic import (
    ensure_owner_directory, seal_read_only, atomic_replace_bytes,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_storage import append_journal, read_journal
from synapse_fleet.claim_forward_status import (
    ForwardStatusError, read_forward_status, record_forward_metrics)
target = (foreign if operation in {'status', 'status-lock'}
          else (file if operation in {'seal', 'append'} else directory))
before = target.stat()
if operation in {'status', 'status-lock'}:
    refusals = []
    delta['forwarded'] = 1
    for call in [lambda:read_forward_status(counters),
                 lambda:record_forward_metrics(counters, delta, clock=lambda:2.0)]:
        try:call()
        except ForwardStatusError as exc:refusals.append(str(exc))
        else:raise AssertionError('foreign status owner was accepted')
    refusal = ('claim-forward status has the wrong owner' if operation == 'status'
               else 'claim-forward status lock has the wrong owner')
    assert refusals == [refusal, refusal]
    assert status_file.read_bytes() == original_status
    assert target.read_bytes() == original_foreign
else:
    try:
        if operation == 'seal':seal_read_only(target, label='foreign segment')
        elif operation == 'append':append_journal(target, 'peer', b'must-not-append\n')
        else:ensure_owner_directory(target, label='foreign directory')
    except JournalIntegrityError as exc:
        refusal = str(exc)
    else:
        raise AssertionError('foreign owner was accepted')
after = target.stat()
assert (after.st_dev, after.st_ino, after.st_uid, after.st_mode,
        after.st_nlink, after.st_size) == (
    before.st_dev, before.st_ino, before.st_uid, before.st_mode,
    before.st_nlink, before.st_size)
assert file.read_bytes() == b'protected'
assert not list(directory.iterdir())
if operation in {'status', 'status-lock'}:
    target.unlink()
    if operation == 'status':
        atomic_replace_bytes(status_file, original_status, label='counter recovery')
    else:atomic_replace_bytes(lock_file, original_foreign, label='lock recovery')
    assert read_forward_status(counters) == expected
    delta['forwarded'] = 2
    recovered = record_forward_metrics(counters, delta, clock=lambda:3.0)
    assert recovered['counters']['forwarded'] == 5
    assert read_forward_status(counters) == recovered
    assert sorted(p.name for p in counters.iterdir()) == [
        '.claim-forward-status.lock', FORWARD_STATUS_NAME]
elif operation == 'append':
    file.unlink()
    append_journal(file, 'peer', b'recovered\n')
    assert read_journal(file, 'peer') == b'recovered\n'
    assert file.stat().st_uid == uid and stat.S_IMODE(file.stat().st_mode) == 0o600
elif operation == 'seal':
    file.unlink()
    atomic_replace_bytes(file, b'recovered', label='segment')
    seal_read_only(file, label='segment')
    assert file.read_bytes() == b'recovered'
    assert file.stat().st_uid == uid and stat.S_IMODE(file.stat().st_mode) == 0o400
else:
    directory.rmdir()
    ensure_owner_directory(directory, label='directory')
    assert directory.stat().st_uid == uid and stat.S_IMODE(directory.stat().st_mode) == 0o700
coverage.stop()
source = Path(sys.argv[4]) / 'synapse_fleet/journal_atomic.py'
print(json.dumps({'operation': operation, 'refusal': refusal, 'effective_uid': uid,
                  'foreign_uid': before.st_uid, 'original_metadata_preserved': True,
                  'public_recovery': True,
                  'python': sys.version.split()[0], 'os_name': os.name,
                  'effective_capabilities': 0, 'no_new_privileges': True,
                  'source_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
                  'source_hashes': {'/runtime/fleet/synapse_fleet/' + name + '.py':
                      hashlib.sha256((source.parent / (name + '.py')).read_bytes()).hexdigest()
                      for name in modules},
                  'coverage': base64.b64encode(coverage.get_data().dumps()).decode('ascii')}))
"""


def foreign_owner_refusal(operation: str) -> dict[str, object]:
    """Exercise ownership refusal and recovery without writable host mounts.

    Parameters
    ----------
    operation : str
        Public sealing, directory preparation, append, or counter custody operation.

    Returns
    -------
    dict[str, object]
        Genuine owner identities, authored refusal, custody and recovery proof.
    """
    assert operation in {"seal", "prepare", "append", "status", "status-lock"}
    uid, gid = os.geteuid(), os.getegid()
    assert uid != 0
    installed = Path(journal_atomic.__file__).resolve()
    source = installed.parent.parent
    packages = Path(sysconfig.get_paths()["purelib"]).resolve()
    before = hashlib.sha256(installed.read_bytes()).hexdigest()
    expected_sources = {"/runtime/fleet/synapse_fleet/journal_atomic.py": installed}
    if operation == "append":
        expected_sources["/runtime/fleet/synapse_fleet/journal_storage.py"] = installed.with_name(
            "journal_storage.py"
        )
    if operation in {"status", "status-lock"}:
        expected_sources["/runtime/fleet/synapse_fleet/claim_forward_status.py"] = (
            installed.with_name("claim_forward_status.py")
        )
    source_hashes = {
        name: hashlib.sha256(path.read_bytes()).hexdigest()
        for name, path in expected_sources.items()
    }
    name = "fleet-atomic-owner-" + uuid.uuid4().hex
    arguments = [
        "docker",
        "run",
        "--rm",
        "--pull",
        "never",
        "--name",
        name,
        "--network",
        "none",
        "--read-only",
        "--pids-limit",
        "32",
        "--memory",
        "256m",
        "--tmpfs",
        "/proof:rw,noexec,nosuid,size=32m",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "CHOWN",
        "--cap-add",
        "SETUID",
        "--cap-add",
        "SETGID",
        "--security-opt",
        "no-new-privileges",
        "--env",
        "PYTHONDONTWRITEBYTECODE=1",
        "--env",
        "COVERAGE_CORE=pytrace",
        "--env",
        "PYTHONPATH=/runtime/fleet:/runtime/packages",
        "--mount",
        f"type=bind,src={source},dst=/runtime/fleet,readonly",
        "--mount",
        f"type=bind,src={packages},dst=/runtime/packages,readonly",
        "-i",
        _IMAGE,
        "python",
        "-",
        str(uid),
        str(gid),
        operation,
        "/runtime/fleet",
    ]
    process = subprocess.Popen(
        arguments,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        stdout, stderr = process.communicate(_WORKER, timeout=HANG_GUARD_SECONDS)
        receipts = os.environ.get("FLEET_OWNER_RECEIPT_DIR")
        stem = name + "-" + operation
        if receipts is not None:
            with (Path(receipts) / (stem + ".json")).open("x") as record:
                json.dump(
                    {
                        "argv": arguments,
                        "exit_code": process.returncode,
                        "stdout": stdout,
                        "stderr": stderr,
                        "worker_sha256": hashlib.sha256(_WORKER.encode()).hexdigest(),
                    },
                    record,
                )
        assert process.returncode == 0, stderr
        assert not stderr, stderr
        result: dict[str, object] = json.loads(stdout)
        assert result["effective_uid"] == uid and result["foreign_uid"] == 0
        assert result["source_sha256"] == before
        assert result["source_hashes"] == source_hashes
        assert all(
            hashlib.sha256(path.read_bytes()).hexdigest() == source_hashes[name]
            for name, path in expected_sources.items()
        )
        assert hashlib.sha256(installed.read_bytes()).hexdigest() == before
        encoded = result.pop("coverage")
        assert isinstance(encoded, str)
        payload = base64.b64decode(encoded, validate=True)
        child = CoverageData(no_disk=True)
        try:
            child.loads(payload)
            assert child.has_arcs() and set(child.measured_files()) == set(expected_sources)
            mapped_arcs: dict[str, list[tuple[int, int]]] = {}
            for child_source, source_path in expected_sources.items():
                arcs = child.arcs(child_source)
                assert arcs is not None
                mapped_arcs[str(source_path)] = arcs
            if receipts is not None:
                with (Path(receipts) / (stem + ".covdump")).open("xb") as record:
                    record.write(payload)
                with (Path(receipts) / (stem + ".mapping.json")).open("x") as record:
                    json.dump(
                        {
                            "sources": {
                                name: {"canonical_source": str(path), "sha256": source_hashes[name]}
                                for name, path in expected_sources.items()
                            },
                            "literal_actual_arcs": {
                                name: len(arcs) for name, arcs in mapped_arcs.items()
                            },
                            "payload_sha256": hashlib.sha256(payload).hexdigest(),
                        },
                        record,
                    )
                stored = CoverageData(basename=str(Path(receipts) / (".coverage." + stem)))
                try:
                    stored.add_arcs(mapped_arcs)
                    stored.write()
                finally:
                    stored.close(force=True)
            active = Coverage.current()
            if active is not None:
                active.get_data().add_arcs(mapped_arcs)
        finally:
            child.close(force=True)
        return result
    finally:
        try:
            cleaned = subprocess.run(
                ["docker", "rm", "--force", name],
                capture_output=True,
                text=True,
                timeout=HANG_GUARD_SECONDS,
            )
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
            process.communicate(timeout=HANG_GUARD_SECONDS)
        assert cleaned.returncode == 0 or "No such container" in cleaned.stderr, cleaned.stderr
