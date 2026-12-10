#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — check the literal TOML paths selected by pre-commit
set -euo pipefail

status=0
for path; do
  # Taplo treats positional paths as globs. Read the exact file instead.
  if ! taplo fmt --check --config .taplo.toml - < "$path"; then
    printf 'TOML formatting check failed for %s.\n' "$path" >&2
    status=1
  fi
done
exit "$status"
