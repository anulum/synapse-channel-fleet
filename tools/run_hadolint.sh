#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — lint every tracked container build recipe with Hadolint
#
# Usage: tools/run_hadolint.sh [HADOLINT]
#
# Lints every tracked Dockerfile and Containerfile, in any directory and under any
# case, at Hadolint's strictest threshold (style), and prints Hadolint's JSON
# report. A finding exits 1. HADOLINT defaults to `hadolint` on PATH.

set -euo pipefail

hadolint_bin="${1:-hadolint}"
if ! command -v "$hadolint_bin" >/dev/null 2>&1; then
  printf 'Hadolint executable not found: %s\n' "$hadolint_bin" >&2
  exit 2
fi
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

git ls-files -z -- \
  ':(icase,glob)**/Dockerfile' ':(icase,glob)**/Dockerfile.*' ':(icase,glob)**/*.Dockerfile' \
  ':(icase,glob)**/Containerfile' ':(icase,glob)**/Containerfile.*' ':(icase,glob)**/*.Containerfile' |
  xargs -0 -r "$hadolint_bin" --failure-threshold style --format json --
