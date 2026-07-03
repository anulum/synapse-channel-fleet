<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Changelog

## [0.1.0] - 2026-07-03

### Added

- Durable hub-to-hub sync daemon over the released open-source core
  (`synapse-channel==0.93.0`): per-peer filesystem mirror with atomic
  cursors, restart replay, bounded batch drains, per-peer exponential
  backoff, and an atomic status snapshot after every cycle.
- `synapse-fleet` operator CLI: `sync run` (durable daemon, `--once` for a
  single cycle) and `sync status [--json]`.
- systemd unit template for headless per-peer deployment, deployment
  runbook, private-index installation notes.
- Tooling: strict mypy, ruff (NumPy docstrings), pytest with 100%
  line+branch coverage against a real `EventStore`, bandit; private CI.
