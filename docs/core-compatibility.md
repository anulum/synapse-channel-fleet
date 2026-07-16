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

Fleet 0.8.1 currently requires exactly `synapse-channel==0.99.5`, including
the `otel` extra when that Fleet extra is selected. The strict loader compares
the manifest with installed Fleet and Core distribution metadata, Core's hub
wire and federation-store versions, and every public Core symbol imported by
Fleet production modules. A mismatch is an installation or release-gate
failure; the loader performs no network or package-manager work.

Core 0.99.5 is published as an immutable PyPI wheel with SHA-256
`2c57885ae2c7b63a4bc74a385cabaf5fe8b54f7acf65dd49e3422f25eefd67b3`.
The RC02 closeout installed that exact wheel beside a freshly built Fleet
0.8.1 wheel in an isolated environment, then passed package dependency,
packaged-contract, installed-metadata, Core seam, and installed CLI checks.
This is released-artifact compatibility evidence; it does not replace the
multi-platform CI, SBOM, provenance, or publication gates owned by RC03.

## Diagnostic test window

Compatibility CI exercises the current product Core 0.99.5 and the previous
diagnostic Core 0.99.4. N−1 is an early warning surface, not an install range:
the wheel metadata remains fail-closed on the single exact product pin. A
successful N−1 run does not authorise production use of N−1.

The consumed-symbol inventory is derived from production imports and checked
against the packaged manifest. Any new Core import therefore requires an
explicit contract update and review rather than silently widening the seam.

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
