<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Cross-hub dependency unblock

This ceremony records a producer on hub B, then a dependent consumer on hub A,
and verifies their relationship from copies of both durable event stores. The
shipped script is
[`demos/cross-hub/dependency_unblock.sh`](../demos/cross-hub/dependency_unblock.sh).
An installed Fleet environment provides it at
`/opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/dependency_unblock.sh`.

A positive offline verdict proves one bounded statement: Core derived exactly
one direct `federation:dependency` edge from the producer release on hub B to
the consumer claim on hub A, with a completed producer ledger snapshot before
the release and explicit clock measurements for both hubs.

It does **not** prove that hub A imported hub B's authoritative board, that a
remote release automatically granted work, or that the offline query changed
either hub. The operator runs the consumer phase only after the producer phase
succeeds. Core records and explains that decision; it is not a distributed
scheduler or a consensus system.

## Evidence boundary

Core 0.99.36 and later commit each CLI release together with an `idempotency` event.
Retain both records in each journal: the operation record binds its response,
request digest and commit sequence to the preceding release. This additional
record does not create a task dependency or grant consumer work.

The verdict checks:

1. hub B recorded the producer's open ledger snapshot, repository claim,
   `done` ledger snapshot, and release in that order;
2. hub A recorded a consumer ledger declaration whose `depends_on` names that
   producer, followed by the consumer claim and release;
3. the queried node is the expected consumer claim and the direct cause is the
   expected producer release;
4. the relationship is exactly `relation=federation` with
   `basis=dependency`;
5. the report carries exactly the two named hubs' clock measurements and no
   skew warning; and
6. the strict JSON verdict was published as a new owner-only file without
   replacing any existing file or symlink.

The hub ids are operator-supplied labels at query time. Bind them to physical
hosts with the captured startup commands, host inventory, and transfer log.
The script alone cannot prove which chassis produced a copied database.

## Prerequisites

- Install Fleet with its exact current product Core pin. Fleet `0.11.0` is
  pinned to `synapse-channel==0.99.61`. The immutable Core 0.99.2 profile in
  the compatibility manifest describes historical implementation evidence,
  not the artifact pair for this fresh physical ceremony.
- Use two dedicated demonstration hubs with different `--hub-id` values and
  separate event stores. Do not use production journals: a hub database can
  contain chat, identity, claim, and path metadata.
- Use one collision-free run id on all three machines, for example
  `cross-hub-20260712-01`.
- Select one tracked repository path on each host. The live phases refuse
  untracked paths because the claim must exercise the real Git-aware surface.
- Keep each optional hub token in a regular, final-non-symlink, owner-only
  token file. Raw `--token` values are refused.
- Discipline both hub clocks with managed time synchronisation. Record the
  measured offset before the ceremony. Cross-hub order is timestamp-based;
  there is no shared sequence number.
- Use plaintext databases only for these dedicated, non-production demo hubs.
  Core accepts a key for the primary analysis database but not a separate key
  for every `--peer`, so this script does not pretend to verify two independently
  encrypted SQLCipher stores. Do not decrypt a production journal for a demo.

The commands below use `hub-b` as the clock reference. Pass `hub-b=0` and the
measured hub-B-minus-hub-A offset for `hub-a`. Replace every path and URI with
the recorded deployment values.

## Phase 1 — producer on hub B

Run against hub B's live URI and its matching event store:

```bash
bash /opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/dependency_unblock.sh producer \
  --uri wss://hub-b.example:8876 \
  --db /var/lib/synapse-b/hub.db \
  --hub-id hub-b \
  --run-id cross-hub-20260712-01 \
  --name cross-hub/hub-b-producer \
  --repo /srv/worktrees/producer \
  --path src/schema.py \
  --token-file /run/credentials/synapse-b.token
```

The phase declares `cross-hub-20260712-01.producer`, claims the tracked path, marks
the ledger task `done`, releases the claim, and checks the recorded
claim/release timeline before returning success. A cleanup trap attempts the
release if a later command fails.

## Phase 2 — consumer on hub A

Run only after the producer phase reports success:

```bash
bash /opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/dependency_unblock.sh consumer \
  --uri wss://hub-a.example:8876 \
  --db /var/lib/synapse-a/hub.db \
  --hub-id hub-a \
  --run-id cross-hub-20260712-01 \
  --name cross-hub/hub-a-consumer \
  --repo /srv/worktrees/consumer \
  --path src/api.py \
  --token-file /run/credentials/synapse-a.token
```

This declares `cross-hub-20260712-01.consumer` with
`depends_on=[cross-hub-20260712-01.producer]`, records the real claim, releases it,
and checks its local timeline. It does not query hub B or infer remote
authority.

## Take consistent snapshots

Do not copy only the main file of a live SQLite WAL database. Use SQLite's
online backup API to produce one transactionally consistent, owner-only
snapshot on each hub. The following standard-library helper creates a new file
and refuses an existing destination:

```bash
umask 077
python3 - /var/lib/synapse-b/hub.db /var/lib/synapse-evidence/hub-b.db <<'PY'
import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

source_path = Path(sys.argv[1]).resolve()
target_path = Path(sys.argv[2]).resolve()
descriptor = os.open(target_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
os.close(descriptor)
try:
    with (
        closing(sqlite3.connect(source_path.as_uri() + "?mode=ro", uri=True)) as source,
        closing(sqlite3.connect(target_path)) as target,
    ):
        source.backup(target)
except BaseException:
    target_path.unlink(missing_ok=True)
    raise
PY
```

Repeat on hub A with its source and evidence paths. Transfer only the two
snapshots over an authenticated encrypted channel to an owner-only directory
on the offline verifier. Record hashes at both ends and delete the snapshots
after the evidence package is sealed under the project's retention policy.

## Phase 3 — offline verifier

Supply one explicit clock measurement for each hub. Missing, duplicate, or
unexpected hub labels fail before the causality query:

```bash
HUB_B_MINUS_HUB_A_SECONDS='+0.014'

bash /opt/synapse-fleet/.venv/share/synapse-fleet/demos/cross-hub/dependency_unblock.sh offline \
  --producer-db ./evidence/hub-b.db \
  --consumer-db ./evidence/hub-a.db \
  --producer-hub hub-b \
  --consumer-hub hub-a \
  --run-id cross-hub-20260712-01 \
  --clock-skew hub-b=0 \
  --clock-skew "hub-a=${HUB_B_MINUS_HUB_A_SECONDS}" \
  --skew-warn-seconds 2 \
  --out ./evidence/dependency-verdict.json
```

The script obtains the consumer claim sequence through `event-query`, runs
`causality causes` across the two stores, then applies its adjacent strict JSON
validator. The output must not already exist. Publication uses an atomic
same-directory hard link, so a file or symlink appearing during validation is
preserved and the run fails instead of overwriting it.

Inspect the retained Core report without modifying it:

```bash
python3 -m json.tool ./evidence/dependency-verdict.json
stat -c '%a %s %n' ./evidence/dependency-verdict.json
```

The mode must be `600`. Preserve the two database hashes, exact Fleet/Core
versions, script commit, hub startup records, clock evidence, command output,
and verdict hash alongside the capture.

## Failure semantics

The script returns non-zero and publishes no positive verdict when any of the
following is true:

- the consumer was claimed before the producer release, so no prior dependency
  completion supports it;
- a claim or release is missing or ambiguous;
- the producer has no unique `done` ledger snapshot before its release;
- a hub id, run id, node, reference, relationship, or dependency basis differs;
- either clock measurement is absent or Core emits a skew warning;
- an evidence file is a symlink, non-regular, over 1 MiB, non-UTF-8, malformed,
  contains duplicate keys, or contains a non-finite JSON constant;
- a token file violates Fleet's owner-only bounded-file policy;
- a command never connects to its hub or never opens its database within the
  startup guard, exceeds the exchange deadline measured from that event, or
  any Core CLI command fails; or
- the output path already exists or becomes occupied before publication.

The token value is passed to short-lived Core commands through the
command-local `SYNAPSE_TOKEN` environment fallback because Core's nested
`task` commands do not expose `--token-file`. It never appears in argv.
Same-user access to a live process environment remains an operating-system
trust boundary; run the ceremony under a dedicated account on shared hosts.

## Current evidence status

The automated acceptance starts two real token-protected Core hub subprocesses
with separate databases, exercises both live phases against a real temporary
Git repository, and verifies the offline causality report. That is strong
implementation evidence, but it is **not** the final cross-hub marketing evidence.

Closing scenario (1) still requires one captured physical hub-B → hub-A →
offline-laptop run with the custody, clock, version, command, and hash records
listed above. Until that capture exists, describe the scenario as implemented
and locally replayed—not as physically demonstrated.
