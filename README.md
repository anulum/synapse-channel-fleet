<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — package overview
-->

# SYNAPSE CHANNEL Fleet (commercial tier)

<p align="center">
  <img src="docs/assets/synapse_channel_fleet_header.png" width="1280" alt="SYNAPSE CHANNEL FLEET — multi-machine fleet fabric for SYNAPSE CHANNEL">
</p>

<p align="center">
  <a href="https://github.com/anulum/synapse-channel-fleet/actions/workflows/ci.yml"><img src="https://github.com/anulum/synapse-channel-fleet/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/anulum/synapse-channel-fleet/actions/workflows/codeql.yml"><img src="https://github.com/anulum/synapse-channel-fleet/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="https://github.com/anulum/synapse-channel-fleet/actions/workflows/clusterfuzzlite.yml"><img src="https://github.com/anulum/synapse-channel-fleet/actions/workflows/clusterfuzzlite.yml/badge.svg" alt="Fuzzing"></a>
  <a href="https://github.com/anulum/synapse-channel-fleet/actions/workflows/security-audit.yml"><img src="https://github.com/anulum/synapse-channel-fleet/actions/workflows/security-audit.yml/badge.svg" alt="Security audit"></a>
  <a href="https://github.com/anulum/synapse-channel-fleet/actions/workflows/link-check.yml"><img src="https://github.com/anulum/synapse-channel-fleet/actions/workflows/link-check.yml/badge.svg" alt="Link check"></a>
  <a href="https://github.com/anulum/synapse-channel-fleet/actions/workflows/docs.yml"><img src="https://github.com/anulum/synapse-channel-fleet/actions/workflows/docs.yml/badge.svg" alt="Docs build"></a>
  <a href="https://codecov.io/gh/anulum/synapse-channel-fleet"><img src="https://codecov.io/gh/anulum/synapse-channel-fleet/branch/main/graph/badge.svg" alt="Coverage"></a>
  <a href="https://doi.org/10.5281/zenodo.25324835"><img src="https://zenodo.org/badge/DOI/10.5281/zenodo.25324835.svg" alt="DOI"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/anulum/synapse-channel-fleet"><img src="https://api.scorecard.dev/projects/github.com/anulum/synapse-channel-fleet/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://github.com/sponsors/anulum"><img src="https://img.shields.io/badge/GitHub-Sponsors-ea4aaa?logo=githubsponsors" alt="Sponsor ANULUM on GitHub"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-proprietary-8a2be2" alt="Licence: proprietary"></a>
  <a href="https://anulum.li/contact.html"><img src="https://img.shields.io/badge/commercial%20licence-contact-0a7d3c" alt="Commercial licence: contact ANULUM"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-blue" alt="Python 3.11+">
  <a href="https://github.com/astral-sh/ruff"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json" alt="Ruff"></a>
</p>

Proprietary multi-machine fleet fabric for SYNAPSE CHANNEL. **Not open
source** — licensed to named licensees under the SYNAPSE Enterprise
Licence Agreement (see `LICENSE`). Distributed to licensees as signed wheels
on GitHub releases, never on public PyPI.

The open-source core provides the federation primitives (multihub
follower, claim forwarding, deny-by-default federation gate with
mTLS+Ed25519, the wire protocol). This package runs them as durable,
operated services: persisted mirrors, per-peer credentials and trust,
licence admission, status and diagnosis.

The package's declared status is alpha. What has been qualified, on which
exact packages, hosts, routes and cases, and what has not, is recorded in
[cross-hub validation](docs/cross-hub-validation.md). This overview claims
nothing beyond that record.

The [documentation site](https://anulum.github.io/synapse-channel-fleet/) describes
the current state of `main`. The documentation of every release stays available
[under `/releases/`](https://anulum.github.io/synapse-channel-fleet/releases/),
with a menu to change the version.

## What it adds over the OSS core

- **`sync_daemon`** — the follower loop as a durable service: a persisted
  per-peer mirror (`peer_journal`) that survives restarts, per-peer due times
  after success and failure, bounded concurrent drains, exponential backoff
  isolation, and an atomic status snapshot after every cycle. Page, new-event,
  and elapsed-time budgets make large backlogs resumable partial successes;
  one slow peer cannot serially block every healthy peer. The daemon holds one
  kernel-backed writer lease for the configured state-root identity. The lease
  binds an abstract Unix socket in the host network namespace and retains the
  validated root descriptor plus the root-local flock; replacing the root path
  cannot admit another writer or redirect its journal writes. A detached root
  stops the daemon, and status/export snapshots identify their writer
  generation. It validates a complete
  page before I/O, fsyncs the active journal before replacing its owner-only
  cursor, rotates bounded immutable checksum-chained segments, and refuses
  startup unless the strict segmented tail equals that cursor. Versioned
  observed-state checkpoints make restart replay proportional to the verified
  suffix; evidence deletion remains an explicit checkpoint-proven operator
  action. A failed poll never advances the cursor (fail-closed). The core's
  optional per-poll authoriser passes through untouched.
- **Live trust reload** — `trust_config` strictly decodes the versioned
  operator schema, `trust_policy` validates federation and certificate
  material, `federation_trust` assembles immutable generations, and
  `live_trust_fetcher` rebuilds authorisation plus pinned TLS before a
  changed generation can open a socket. Invalid live updates deny that poll;
  the daemon never falls back to a cached allow generation.
- **Versioned per-peer configuration** — one strict JSON document carries the
  local/state settings, bounded scheduler and journal-rotation policy, and each peer's URI,
  cadence, page limit, token-file reference, and trust references. Bearer
  values are forbidden in JSON. Owner-only files are re-read just in time;
  different peers never share a global token, rotations rebuild only that
  peer's transport, and reflected credential text is redacted before status.
- **Offline licence admission** — configured daemon and claim-forward starts
  verify a strict Ed25519-signed named-licensee document against local public
  keys before reading peer credentials or opening sockets. Product, tier,
  validity interval, signing-key revocation, and local-plus-peer hub count fail
  closed. Verification is local: no account lookup, telemetry, or phone-home.
- **`synapse-fleet` CLI** — a separate binary (the OSS `synapse` surface
  is untouched): `sync run` operates the daemon, `sync status [--json]`
  reads the last snapshot one-shot (including per-peer `skew=+N.Ns` clock
  drift and Core-negotiated local/peer/effective wire versions with observation
  age), `doctor` runs a read-only federation
  health pass (daemon status freshness, reachability + RTT, cursor lag, mirror
  integrity, TLS certificate expiry, per-peering revocation/expiry, and each configured
  peer hub's cross-hub forward backlog from Core `/health`), `observed`
  renders peers' coordination state OFFLINE from the mirror with every
  claim tagged `observed@<hub>` (advisory, never local authority), and
  `federation` manages the key/certificate lifecycle (zero-downtime
  add-new-then-revoke-old pin/key rotation, revoke/reinstate, list).
  `journal verify` reports strict mirror/cursor, disk, segment-age, checkpoint,
  replay-suffix, and prunable-prefix health. `journal checkpoint` persists the
  verified fold basis; `journal prune --before-checkpoint` is the only path that
  deletes retained history, and `journal rebind-peer` clears one peer whose hub
  journal was replaced only after archiving every file it removes. The explicit
  `journal repair-cursor` action can only move an ahead
  cursor backward to the verified journal tail. `journal source-merkle` and
  `journal merkle --source-receipt ... --source-key ...` produce independently
  signed Core-compatible commitments of the public view after authenticating
  the transferred source boundary; `journal audit-equality` verifies both
  deployment signatures, the same named view and equal log state offline.
- **Maintenance evidence** — `maintenance preview` validates a proposed
  configuration, signed licence, pinned TLS material, retained rollback copy,
  service dependencies and live authenticated peer state before an operator
  change. `maintenance verify` requires a live probe newer than the preview
  and checks cursor progress or confirms an idle peer has caught up.
  Typed authentication findings survive credential redaction and remain
  distinct from unreachable peers and superseded connections.
  Both commands are read-only; see the [maintenance runbook](docs/maintenance.md).
- **Granted attachment transfer** — `synapse-fleet attachment fetch` reads one
  object a peer hub's owner granted to this hub, resumes an interrupted
  transfer, writes the bytes only after their SHA-256 matches and records the
  transfer; see [attachment transfer](docs/attachment-transfer.md).
- **Lease-correct claim forwarding** — `synapse-fleet forward claim` selects
  one configured owner and reads its current token/trust generation. Exact
  request bodies share an in-flight call or a verified live grant through a
  bounded LRU/TTL; denials and malformed, mismatched, or expired verdicts are
  never cached. `forward status` exposes cumulative forwarded, granted,
  denied, failed, retry, and deduplication counters.
- **Per-peer wire compatibility** — each successful poll carries Core's
  authoritative `ProtocolNegotiation` into status and doctor. Matching,
  legacy/absent, older, and newer peers remain distinguishable without
  redefining Core's negotiate-down policy. Failed polls preserve the last
  successful observation and expose its age.

## Build boundary

Builds against the exact current product Core (`synapse-channel==0.99.81` in
`pyproject.toml`). The packaged [Core compatibility contract](docs/core-compatibility.md)
separates that product pin and its 0.99.5 diagnostic matrix from the immutable
Core 0.99.2 cross-hub evidence profiles. Wire types and federation logic are consumed,
never redefined — interoperability stays in the open-source core.

The [public Python API](docs/public-api.md) lists every supported package-root
export and its stability boundary. Deeper modules are implementation surfaces.

## Getting Started

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check src tests && .venv/bin/ruff format --check src tests
.venv/bin/mypy
.venv/bin/mypy --strict tests/test_journal_lock.py tests/test_journal_retention.py
.venv/bin/pytest --cov
```

Linux fault tests require `strace` and `libseccomp2` in addition to the Python
development dependencies. On Debian or Ubuntu, install them with
`sudo apt-get install --no-install-recommends strace libseccomp2`.
The tests use actual process termination, file-size limits and kernel syscall
restrictions; missing prerequisites fail the tests. The foreign-owner regression
also requires an accessible Docker daemon and this cached immutable image:

```bash
docker pull python@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
```

It creates the foreign-owned lock only in a disposable private container tmpfs,
drops to the test runner's UID before exercising `PeerJournal.writer_lock`, and
mounts source and installed dependencies read-only. It needs no writable host
mount, host account change or privileged container. Run it as a non-root user;
missing prerequisites fail rather than skip. Bind-mount checks remain separate
owner-run proofs.

The development container (`.devcontainer/devcontainer.json`) starts from the
Python 3.12 devcontainers image, pinned by digest in the `Dockerfile` beside it,
which is the Python every single-version CI job uses. It installs `strace` and `libseccomp2` as the CI
test job does, then the hash-locked CI test profile with `--require-hashes`
and the package without dependencies. It has no Docker daemon, so the
foreign-owner regression fails inside it; run that test on the host.

## CI and private build evidence

Separate least-privilege workflows independently own Python quality, the exact
Core current/N−1 wheel matrix, the declared dependency floors, security,
proprietary licence enforcement, build evidence with the GitHub release of a
signed version tag, CodeQL, the documentation link check, the strict
documentation site build with its WCAG 2.2 AA audit, published from main to
GitHub Pages, the published OpenSSF
Scorecard analysis of the default branch, the format and prose hooks, the
dependency review of pull requests, the platform lanes, fuzzing, mutation
testing, the Lean proofs and the audits of commit messages and of past runs.
External Python dependencies are fully
hash locked, and every committed lock is checked against OSV: by a pinned
OSV-Scanner, or, for Semgrep's own lock, by pip-audit under an expiring owner
exception. Third-party action pins are required to resolve as exact commit
objects through GitHub's Git Database API, read with the job's own token.
Gitleaks is installed only after
its pinned release archive digest is verified. The build workflow produces a
wheel, sdist, CycloneDX SBOM, SHA-256 digest set, and deterministic unsigned
SLSA provenance input. For a version tag, the same workflow signs SLSA
provenance for that exact payload and creates the GitHub release; no workflow
can publish to PyPI or any other package index. See
[CI and private supply-chain contract](docs/ci-supply-chain.md).
Access to another object's private members is held to a reviewed ledger; see
[Private-access ledger](docs/private-access-ledger.md).

The Python 3.11–3.15 package suite uses two complete module shards per
interpreter, with at most eight package workers. Every worker discovers the
current suite. The planner balances modules using successful main timing
history or the committed package baseline when the cache is cold. The existing
`quality (3.xx)` checks require
all package and tooling jobs, verify the complete disjoint test union, and
apply the 95.71% package coverage floor after combining real branch data.
CI tooling still requires 100% coverage, and native Windows custody remains a
separate job. The union of every Linux ledger with the native Windows ledger is
held to a 100% combined floor. Timing history is published only after every
aggregate succeeds.

See [cross-hub validation](docs/cross-hub-validation.md) for the finite physical
Linux matrix, exact tested artifacts, network prerequisites and result scope.

## Usage

Validate and run the versioned configuration:

```bash
synapse-fleet config validate /etc/synapse-fleet/hubA.json
synapse-fleet sync run --config /etc/synapse-fleet/hubA.json
```

See [`deploy/fleet.example.json`](deploy/fleet.example.json) and
[Versioned Fleet configuration](docs/fleet-configuration.md). The signed
document and trust-store contracts are in
[Offline Fleet licence verification](docs/licence-verification.md). The former
global flags remain as one explicitly deprecated compatibility path, still
requiring explicit licence inputs. There is no inline `--token`: a token would
be visible in the process list, so peer tokens come only from owner-only
`token_file` entries in the versioned config. These prove the effective owner
and mode `0400` or `0600` on POSIX, or the current user's SID and owner-only
DACL on Windows. See the [token-file contract](docs/fleet-configuration.md#token-file-contract).

Forward one operator claim through its configured owner and inspect the
durable counters:

```bash
synapse-fleet forward claim \
  --config /etc/synapse-fleet/hubA.json \
  --peer hubB --namespace PROJ --claimant PROJ/operator-1 \
  --task-id RELEASE-2026-07-10 --claim-file /run/synapse-fleet/claim.json \
  --json
synapse-fleet forward status \
  --state-dir /var/lib/synapse-fleet/hubA --json
```

See [Lease-correct claim forwarding](docs/claim-forwarding.md) for exact
fingerprints, lease/release invalidation, retries, exit codes, and status
semantics.

Diagnose live peers and retained daemon status:

```bash
synapse-fleet doctor --config /etc/synapse-fleet/hubA.json \
  --state-dir /var/lib/synapse-fleet/hubA --local-id hubA \
  --peer hubB=wss://hubB:8890 --max-status-age 300 --json
```

`doctor` requires a daemon status snapshot at most 300 seconds old by default.
Missing, stale, future-dated, or wrong-identity status produces exit 1 even when
all live peer probes succeed. `--max-status-age SECONDS` accepts a finite,
nonnegative limit; future timestamps always fail. JSON `status_warnings` and
text findings describe local status separately from peer reachability. A fresh
snapshot records a completed daemon cycle; it does not prove the process is
still running. See [the diagnosis contract](docs/public-api.md#deployment-diagnosis).

Verify durable state while the daemon is stopped:

```bash
synapse-fleet journal verify \
  --state-dir /var/lib/synapse-fleet/hubA --json
synapse-fleet journal checkpoint \
  --state-dir /var/lib/synapse-fleet/hubA --json
synapse-fleet journal prune \
  --state-dir /var/lib/synapse-fleet/hubA \
  --before-checkpoint --json
```

The commands refuse a live daemon lock. Verification rejects malformed events,
non-monotonic sequences, non-finite timestamps, broken segment chains, invalid
checkpoints, and any cursor/tail mismatch. Prune never runs automatically and
removes only the immutable prefix proven by the current checkpoint. See
[Journal integrity and recovery](docs/journal-recovery.md) and
[Bounded journal segments and explicit retention](docs/journal-retention.md)
before taking a repair or retention action.

Observe one existing event journal without pruning those peer segments:

```bash
synapse-fleet journal export /var/lib/synapse/events.db --json
synapse-fleet journal retention /var/lib/synapse/events.db --as-of 1760000000
```

`export` prints the payload-free commitment of that snapshot. `retention`
compares the oldest retained event with a six-calendar-month anniversary and
deletes nothing. A missing journal, key, clock, or budget refuses the command.
Segment prune remains the separate `journal prune` command above.

Ask what is safe to run again, what has already happened, and which node is
stale. The command only reads:

```bash
synapse-fleet incident timeline /var/lib/synapse/events.db --task T --json
```

Each task gets `SAFE_TO_RETRY`, `ALREADY_HAPPENED`, `UNKNOWN_INQUIRE`, or
`STALE_NODE`, with the evidence that verdict rests on. `--since` limits the
printed events and does not drop an earlier refusal. A retry is called safe
only when `--state-dir` shows the peer cursor equal to its tail. Unknown is
never reported as safe. A hub journal opens with the hub's own
`<journal>.rowmac.key`, or with the key named by `--row-mac-key`. A hub that
journals operation records answers from them; `--peer-id` names the hub in
`--state-dir`. See [Incident timeline](docs/incident-timeline.md).

Rehearse the three-machine audit-equality ceremony with
[`demos/cross-hub/audit_equality.sh`](demos/cross-hub/audit_equality.sh). The source hub and
complete Fleet mirror sign the same Core RFC 6962 state with distinct deployment
keys; the final verifier needs only both receipts and public keys. The exact
trust boundary, SQLCipher option, maintenance lock, failure semantics, and
current multi-machine evidence status are documented in
[Cross-hub signed audit equality](docs/cross-hub-demo-evidence.md).

The companion
[`demos/cross-hub/dependency_unblock.sh`](demos/cross-hub/dependency_unblock.sh) records a
completed producer on hub B and a later dependent claim on hub A, then verifies
the exact `federation:dependency` cause offline. It requires explicit clock
evidence for both hubs and never claims remote auto-grant or board replication.
The database custody boundary, three phases, and still-open physical-machine
capture are documented in
[Cross-hub dependency unblock](docs/cross-hub-dependency-unblock.md).

[`demos/cross-hub/partition_drill.sh`](demos/cross-hub/partition_drill.sh) runs the companion
cross-hub fail-closed partition drill. A real peer contest is observed before the
operator drops the named link; while disconnected, the edge retains the exact
`partitioned` denial and Fleet freezes its advisory semantic view; after the
same link heals, the peer release merges once and a second cycle is idempotent.
Raw tokens and arbitrary link-control commands are refused. The automated
two-hub TCP-relay replay is implementation evidence; the physical hub-B to
hub-A to offline-laptop capture remains open. The exact deployment, clock,
custody, failure, and claim boundaries are documented in
[Cross-hub fail-closed partition drill](docs/cross-hub-partition-drill.md).

[`demos/cross-hub/otel_federated_trace.sh`](demos/cross-hub/otel_federated_trace.sh) runs
the fourth cross-hub ceremony: one real Fleet cycle over at least two peer journals,
then Core's production OTLP/HTTP exporter and an offline binding between the
new owner-only export receipt and the collector's raw protobuf request. Stable
event span ids include each authoring hub, and recorded cross-hub causes become
resolvable `federation:<basis>` links. The automated real-hub replay proves the
protocol path. Event spans use the bounded `structural` profile by default, so
owner, path, free-text, and worktree attributes are omitted from the actual
OTLP protobuf; an explicit `diagnostic` profile opts in and is bound into the
receipt. Physical host separation and a Grafana/Jaeger view remain open and are
recorded as false in local receipts and verdicts. Deployment, raw capture,
privacy profiles, clock, custody, and failure boundaries are documented in
[Cross-hub federated OpenTelemetry trace](docs/cross-hub-otel-federated-trace.md).

`sync status` reports `caught_up`, the exhausted budget (when partial), and
the last page/event counts per peer. See
[Fair scheduling and bounded drains](docs/sync-scheduling.md) for exact
semantics and tuning.

The same status reports Core's negotiated local, advertised peer, and effective
wire versions. Legacy/absent, older, and newer advertisements retain Core's
bounded warning; transport failures retain the last successful observation and
its increasing age. See
[Per-peer wire compatibility](docs/wire-compatibility.md) for the JSON and
doctor contracts.

Trust config version 1 uses `signing_key_ids` and `certfiles` arrays so
old and new material can overlap during rotation. Each poll captures and
validates the config, federation store, and certificate bytes as one
generation. See [deploy/README.md](deploy/README.md) for the schema and
rotation order.

Deployment (systemd, headless): see `deploy/README.md`. Hub behind NAT or
a TLS-terminating reverse proxy (Caddy, pinned certificate):
`docs/nat-proxy-deployment.md`.

---

<p align="center">
  <a href="https://www.anulum.li">
    <img src="docs/assets/protoscience_logo.png" height="44" alt="PROTOSCIENCE">
  </a>
  <br><br>
  <a href="https://www.anulum.li">
    <img src="docs/assets/anulum_logo.png" height="70" alt="ANULUM">
  </a>
  &nbsp;&nbsp;&nbsp;&nbsp;
  <a href="https://www.anulum.li">
    <img src="docs/assets/fortis_studio_logo.jpg" height="70" alt="Fortis Studio">
  </a>
  <br>
  <em>Developed by <a href="https://www.anulum.li">ANULUM</a> / Fortis Studio under PROTOSCIENCE</em>
</p>

## Text and data mining reservation

The rightsholder, Miroslav Šotek (ANULUM), expressly reserves the use of the
works in this repository for text and data mining, including the collection of
this content for, and its use in, training, fine-tuning or evaluating machine
learning and artificial intelligence models, in accordance with Article 4(3) of
Directive (EU) 2019/790 and the national provisions transposing it.

No permission for such use has been granted beyond what the licence in
`LICENSE` grants. This reservation does not change that licence: uses the
licence permits remain permitted on its terms, including its attribution and
share-alike conditions.

Reservation made on 2026-10-19. Requests for permission: contact the
rightsholder through the contact listed in this repository.
