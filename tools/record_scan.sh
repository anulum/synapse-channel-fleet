#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — run one security scanner and keep its exit status as evidence
#
# Usage: tools/record_scan.sh NAME COMMAND [ARGUMENT...]
#
# Runs COMMAND, writes its exit status to scan-evidence/NAME.exit, and exits
# with that same status. tools/check_scan_evidence.py reads the status beside
# the scanner's own report, so it can tell a finding from a scanner that did
# not finish. NAME is lower-case letters, digits, dots and hyphens.

set -uo pipefail

if [[ $# -lt 2 || ! $1 =~ ^[a-z0-9][a-z0-9.-]*$ ]]; then
  printf 'usage: %s NAME COMMAND [ARGUMENT...]\n' "$0" >&2
  exit 2
fi
name=$1
shift
mkdir -p scan-evidence || exit 2
status=0
"$@" || status=$?
printf '%s\n' "$status" > "scan-evidence/$name.exit" || exit 2
exit "$status"
