#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — scan the committed lock files with OSV-Scanner
#
# Usage: tools/run_osv_scanner.sh OSV_SCANNER [SCAN_OPTION...]
#
# OSV_SCANNER is the executable tools/install_osv_scanner.py installed; each
# SCAN_OPTION, such as --format json, goes to its "scan source" command. Every
# tracked Python lock and npm lock file is scanned, except
# Semgrep's own lock, which security-audit.yml audits against OSV under the owner's
# expiring exception. The scanner's exit status is the result (non-zero on a
# known vulnerability).
set -euo pipefail
cd "$(dirname -- "${BASH_SOURCE[0]}")/.."

scanner=${1:?usage: tools/run_osv_scanner.sh OSV_SCANNER}
locks=()
while IFS= read -r lock; do
  case "$lock" in
    # Semgrep's own lock carries advisories under the owner's expiring exception
    # (semgrep-exceptions.toml); security-audit.yml audits it against OSV with those ids.
    */requirements-semgrep.txt) continue ;;
    *.txt) locks+=("--lockfile=requirements.txt:$lock") ;;
    *) locks+=("--lockfile=$lock") ;;
  esac
done < <(git ls-files -- '.github/requirements/*.txt' pylock.toml '*package-lock.json')
if [ "${#locks[@]}" -eq 0 ]; then
  printf 'no committed lock file to scan\n' >&2
  exit 2
fi
exec "$scanner" scan source "${@:2}" "${locks[@]}"
