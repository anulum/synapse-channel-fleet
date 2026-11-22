<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Cross-hub fail-closed partition drill

This ceremony proves that an edge hub retains an already observed namespace
contest while its link to the peer is down, Fleet freezes the semantic observed
view at its last verified cursor, and both surfaces converge deterministically
after the same link heals. The shipped entry point is
[`demos/cross-hub/partition_drill.sh`](../demos/cross-hub/partition_drill.sh).
An installed Fleet environment provides it at
`/opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/partition_drill.sh`.

A positive verdict does **not** claim consensus, automatic remote grants, or
discovery of a new contest created after disconnection. The contest is created
and observed before the link is removed. During the outage, the peer releases
it locally; the edge must keep refusing until it imports that release after
reconnection. Fleet's observed view remains advisory and grants no authority.

## Evidence contract

The four live receipts and offline verdict establish all of the following:

1. hub B obtained the exact contest claim and hub A returned Core's exact
   `partitioned` refusal before the link was removed;
2. hub B recorded the contest claim followed by its release while the edge link
   was down;
3. hub A still returned the exact `partitioned` refusal during the outage;
4. the failed Fleet poll retained the mirrored cursor and semantic task/claim
   projection while recording a real transport failure;
5. after link restoration, hub A granted and released a fresh probe, Fleet
   imported the peer release, and the peer contest disappeared;
6. a second healed sync retained the same cursor and semantic view;
7. the phase identities, task ids, Fleet configuration hash, Core/Fleet
   versions, corrected times, and receipt hashes agree; and
8. the verdict records `physical_host_separation_proven=false`.

Rendering timestamps and failure counters are not part of the frozen semantic
view. They are expected to change. The verifier compares the peer id, cursor,
event count, tasks, progress count, and exact advisory notice separately from
failure telemetry.

## Deployment boundary

Use dedicated demonstration hubs and a new Fleet state directory. Do not point
the drill at a production hub or journal: event stores and observed views can
contain identity, task, path, and claim metadata.

The safest physical layout for the current product Core `0.99.63` is:

- hub B listens on peer-host loopback;
- an authenticated encrypted tunnel exposes hub B at a loopback endpoint on
  the edge host, for example `ws://127.0.0.1:9888`;
- hub A's `--multihub-watch` and Fleet's sole peer both use that endpoint; and
- the operator drops and restores the tunnel outside the demo script.

This keeps a standing-watch token out of process arguments. Core 0.99.63 can
also read that token from an owner-only file, `--multihub-watch-token-file`,
which the hub reads again at every watch poll, as `--token-file` serves hub
clients. Before 0.99.51 the separate `--multihub-watch-token` option had no
file form. Do not move that secret into argv to make the demonstration
convenient. Use a loopback hub behind the authenticated link, the watch token
file, or an equivalently isolated and reviewed transport.

The compatibility manifest's immutable Core 0.99.2 partition profile records
historical implementation evidence only. A fresh physical ceremony must record
the exact current Fleet/Core artifact pair separately.

With Core 0.99.36 and later, CLI release adds an `idempotency` commit event after the
release event. Fleet's journal cursor covers both records; compare it with the
retained committed journal sequence, rather than counting semantic task events.
The partition freeze and post-heal task view still require separate proof.

Start hub B on its host with its durable demonstration database:

```bash
synapse hub \
  --host 127.0.0.1 --port 8876 \
  --hub-id hub-b \
  --db /var/lib/synapse-b-cross-hub/hub.db
```

After the controlled link presents hub B at edge-host port `9888`, start hub A:

```bash
synapse hub \
  --host 127.0.0.1 --port 8877 \
  --hub-id hub-a \
  --db /var/lib/synapse-a-cross-hub/hub.db \
  --namespace-owner CROSS-HUB-PARTITION=hub-a \
  --multihub-watch hub-b=ws://127.0.0.1:9888 \
  --multihub-watch-interval 1
```

The Fleet version-2 configuration on the edge must contain exactly one peer
named `hub-b`, use the same controlled-link URI, and name the exact state
directory passed below. Its signed licence must admit the local hub plus that
peer. If the link endpoint requires a client token, use the configuration's
`token_file` field. Validate the complete configuration before the baseline:

```bash
synapse-fleet config validate /etc/synapse-fleet/cross-hub-partition.json
```

Create a dedicated Git worktree with one harmless tracked probe file. Every
claim in the ceremony passes through the real Git-aware claim surface; an
untracked path is refused. Use one collision-free run id across all phases.

## Phase 1 — baseline on the edge host

Run while the controlled link is healthy:

```bash
bash /opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/partition_drill.sh baseline \
  --run-id cross-hub-partition-20260712-01 \
  --namespace CROSS-HUB-PARTITION \
  --edge-hub hub-a \
  --peer-hub hub-b \
  --edge-uri ws://127.0.0.1:8877 \
  --peer-uri ws://127.0.0.1:9888 \
  --fleet-config /etc/synapse-fleet/cross-hub-partition.json \
  --state-dir /var/lib/synapse-fleet/cross-hub-partition \
  --repo /srv/cross-hub-partition-probe \
  --path probe.txt \
  --host-label edge-chassis-record-01 \
  --out /var/lib/synapse-cross-hub-evidence/baseline.json
```

Optional secured client endpoints use `--edge-token-file` and
`--peer-token-file`. Raw `--token`, `--edge-token`, and `--peer-token` values
are refused. The baseline waits for the real peer contest to reach hub A, then
records the exact denial, successful Fleet status, and advisory contested view.
It intentionally leaves the peer contest active.

Record the link endpoint, route or tunnel identity, both process start records,
current clocks, and the successful baseline output. Then remove only the named
hub-B link outside the script. Do not stop either hub or delete Fleet state.

## Phase 2 — peer release while disconnected

On the peer host, use hub B's local endpoint and matching event store:

```bash
bash /opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/partition_drill.sh peer-release \
  --run-id cross-hub-partition-20260712-01 \
  --namespace CROSS-HUB-PARTITION \
  --edge-hub hub-a \
  --peer-hub hub-b \
  --peer-uri ws://127.0.0.1:8876 \
  --peer-db /var/lib/synapse-b-cross-hub/hub.db \
  --host-label peer-chassis-record-02 \
  --out /var/lib/synapse-cross-hub-evidence/peer-release.json
```

Add `--peer-token-file` only when hub B's local client endpoint is secured. The
phase needs the Core CLI and the adjacent validator; it does not invoke the
Fleet executable. It releases the exact contest and records the durable
claim-then-release timeline without contacting hub A.

## Phase 3 — retained denial on the edge host

Keep the link down and run:

```bash
bash /opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/partition_drill.sh partition \
  --run-id cross-hub-partition-20260712-01 \
  --namespace CROSS-HUB-PARTITION \
  --edge-hub hub-a \
  --peer-hub hub-b \
  --edge-uri ws://127.0.0.1:8877 \
  --fleet-config /etc/synapse-fleet/cross-hub-partition.json \
  --state-dir /var/lib/synapse-fleet/cross-hub-partition \
  --repo /srv/cross-hub-partition-probe \
  --path probe.txt \
  --host-label edge-chassis-record-01 \
  --out /var/lib/synapse-cross-hub-evidence/partition.json
```

The phase accepts only the exact retained `partitioned` denial. It runs one
bounded Fleet cycle, which must record a transport failure without advancing
the mirrored cursor, then captures status and the advisory view.

## Phase 4 — deterministic heal

Restore the same authenticated link outside the script and record the restore
time and endpoint identity. Do not replace either hub or the Fleet state
directory. Then run:

```bash
bash /opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/partition_drill.sh heal \
  --run-id cross-hub-partition-20260712-01 \
  --namespace CROSS-HUB-PARTITION \
  --edge-hub hub-a \
  --peer-hub hub-b \
  --edge-uri ws://127.0.0.1:8877 \
  --fleet-config /etc/synapse-fleet/cross-hub-partition.json \
  --state-dir /var/lib/synapse-fleet/cross-hub-partition \
  --repo /srv/cross-hub-partition-probe \
  --path probe.txt \
  --host-label edge-chassis-record-01 \
  --out /var/lib/synapse-cross-hub-evidence/heal.json
```

The phase waits for hub A to clear the retained contest, obtains and releases
one exact probe claim, and performs two Fleet sync/render cycles. Both cycles
must settle at the same cursor and semantic view.

## Transfer and offline verdict

Measure each hub host's wall-clock offset against the same trusted reference.
Each `HUB=SECONDS` value means `local clock minus reference clock`; the verifier
subtracts it from the corresponding receipt time. Preserve the measurement
command, source, timestamp, and uncertainty. The default warning threshold is
five seconds and can be lowered with `--skew-warn-seconds`.

Transfer only the four owner-only receipts through an authenticated encrypted
channel to the offline laptop. Record SHA-256 hashes before and after transfer;
the verdict also embeds each exact input hash. Run with no hub or Fleet network
access:

```bash
bash /opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/partition_drill.sh offline \
  --baseline ./evidence/baseline.json \
  --peer-release ./evidence/peer-release.json \
  --partition ./evidence/partition.json \
  --heal ./evidence/heal.json \
  --clock-skew hub-a=+0.012 \
  --clock-skew hub-b=-0.004 \
  --skew-warn-seconds 2 \
  --out ./evidence/partition-verdict.json
```

The output must not exist. Publication creates a mode-`0600` file through a
same-directory hard link; an existing file, symlink, or concurrent winner is
preserved and the run fails. Inspect and hash the result without modifying it:

```bash
python3 -m json.tool ./evidence/partition-verdict.json
stat -c '%a %s %n' ./evidence/partition-verdict.json
sha256sum ./evidence/*.json
```

## Failure semantics

Every phase returns non-zero and publishes no positive receipt when any of the
following applies:

- a command exceeds its bounded timeout or a required executable is absent;
- a hub id, namespace, run id, host label, tracked path, or phase option is
  missing, duplicated, unsafe, or inconsistent;
- the peer grant, partitioned denial, release, or timeline differs from the
  exact Core contract;
- Fleet config names another peer or state directory;
- successful status is dirty, partition status lacks a real failure, observed
  status disagrees with sync status, or the advisory boundary is absent;
- the cursor/view advances during the outage, heal does not advance, or the
  second healed projection differs;
- a receipt is non-regular, a final symlink, unstable, over 1 MiB, malformed,
  duplicate-keyed, non-UTF-8, or contains a non-finite number;
- either clock measurement is absent, duplicated, non-finite, unexpected, or
  exceeds the warning threshold; or
- an output exists or becomes occupied before publication.

The script never executes an operator-supplied drop or heal command. Its
cleanup trap releases a live probe after a later failure and removes only its
private temporary directory. A successful baseline deliberately preserves the
peer contest for the outage phase.

## Current evidence status

Automated acceptance starts two real Core hub subprocesses with separate event
stores, uses a real Git worktree, routes the standing watch and Fleet follower
through a stoppable TCP relay, executes all five shipped phases, and verifies
the exact freeze and deterministic heal. This is strong single-workstation
implementation evidence, but it is **not** the final cross-hub physical demonstration.

Closing scenario (2) still requires a captured hub-B → controlled-link → hub-A
run on separate physical hosts, followed by offline-laptop verification with
the clock, custody, process, command, version, and hash records listed above.
Until that package exists, describe the scenario as implemented and locally
replayed—not as physically demonstrated.
