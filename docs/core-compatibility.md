<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Core compatibility contract

Fleet carries one packaged, machine-readable contract at
`synapse_fleet/core_compatibility.json`. It separates three facts that must not
be collapsed into one version string.

## Product requirement

Fleet 0.8.1 currently requires exactly `synapse-channel==0.99.18`, including
the `otel` extra when that Fleet extra is selected. The strict loader compares
the manifest with installed Fleet and Core distribution metadata, Core's hub
wire and federation-store versions, and every public Core symbol imported by
Fleet production modules. A mismatch is an installation or release-gate
failure; the loader performs no network or package-manager work.

Core 0.99.18 is published as an immutable PyPI wheel with SHA-256
`1392b5693d0146d42cc5e9725448ef20a8afe3d5fc62ff705dbce53595392e1e`
(Verified: https://pypi.org/pypi/synapse-channel/0.99.18/json). The pin is the
latest published SYNAPSE-CHANNEL release at verification time.
This is released-artifact compatibility evidence; it does not replace the
multi-platform CI, SBOM, provenance, or publication gates owned by RC03.

## Diagnostic test window

Compatibility CI exercises the current product Core 0.99.18 and the previous
diagnostic Core 0.99.5. N−1 is an early warning surface, not an install range:
the wheel metadata remains fail-closed on the single exact product pin. A
successful N−1 run does not authorise production use of N−1.

The consumed-symbol inventory is derived from production imports and checked
against the packaged manifest. Any new Core import therefore requires an
explicit contract update and review rather than silently widening the seam.

## Capability ownership and release state

Schema v2 adds a strict `capability_support` matrix. `supported` means the
published Core pin and this Fleet package can execute the named Fleet surface;
`core-owned` means Fleet deliberately preserves evidence but does not duplicate
Core's local coordination/security/client implementation; and
`pending-core-release` records source-complete integration that cannot become a
product claim until an immutable Core release is published and the exact pin is
advanced. In particular, client-mTLS following and minimized Fleet health are
Fleet-supported. Core 0.99.18 also supplies content-bound task-parent semantics
that Fleet's version-two checkpoint preserves across current causal heads, and
closes the separate release gate for the multi-hub serving policy and secure
relay/dead-letter route. These surfaces are bound to their required symbols in
that exact installed artifact.

Each capability also declares one promotion gate. Fleet-owned implementations
use `fleet-source`; deliberately unimplemented Core-local surfaces use
`core-ownership`; and every Core/shared product claim uses `installed-core` with
a canonical non-empty module/symbol inventory. A supported `installed-core`
capability must bind `released_core_version` to the exact product pin. A pending
capability must leave that version empty while retaining the symbols a future
release must provide.

The installed-artifact validator imports and verifies those symbols only for
supported capabilities. Therefore changing a pending row's `status` is not a
promotion: the strict parser first requires the exact released product version,
and the artifact gate then requires the pinned installed Core to expose every
declared module and symbol. Advancing support requires a real immutable Core
release, an exact metadata/manifest pin update, and a passing installed-artifact
check; a JSON assertion alone cannot satisfy the contract.

## Immutable evidence profiles

The four D3 implementation receipts remain bound to Core 0.99.2, their exact
Fleet commits, and their exact wheel SHA-256 digests. Raising the product pin
does not rewrite those facts:

- signed audit equality — `015b145c537c64b03334bc090bdba5ad04299506`;
- dependency unblock — `dda17fcd1f28b21f49ca438389a08f0518c91d27`;
- partition recovery — `2c39a7a8a5698ecedac4775851daca50c70655b7`;
- federated OpenTelemetry — `1a19f4fddd5bf325426ab7bb62b752fd22682f1e`.

Those profiles describe historical implementation evidence only. Fresh soak,
physical-host, collector-view, and delivery evidence must record a new exact
Fleet/Core artifact pair separately.

## Operator and release checks

For an installed candidate, run the focused contract cohort:

```bash
python -m pytest -q tests/test_core_compatibility.py tests/test_core_contract.py
```

The compatibility workflow owns installation of each diagnostic matrix member.
Runtime Fleet code never resolves, downloads, or substitutes a Core package.
