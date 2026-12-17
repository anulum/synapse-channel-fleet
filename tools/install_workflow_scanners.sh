#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — install the pinned scanners: Actionlint, Zizmor and Hadolint
#
# Usage: tools/install_workflow_scanners.sh DIRECTORY
#
# Downloads each Linux x86-64 release file from GitHub, checks it against the
# SHA-256 pinned here before anything is extracted or made executable, and leaves
# the executables DIRECTORY/actionlint, DIRECTORY/zizmor and DIRECTORY/hadolint.
# A digest mismatch stops the script first, so a tampered download never yields
# a runnable file.

set -euo pipefail

if [[ $# != 1 ]]; then
  printf 'usage: %s DIRECTORY\n' "$0" >&2
  exit 2
fi
directory=$1
mkdir -p -- "$directory"

ACTIONLINT_VERSION=1.7.12
ACTIONLINT_SHA256=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
ZIZMOR_VERSION=1.33.1
ZIZMOR_SHA256=3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43
HADOLINT_VERSION=2.16.1
HADOLINT_SHA256=a61d39d96e6567f80066a978f37374116392ebae7024f1e09130eb1c96402244

fetch() {
  local url=$1 archive=$2 digest=$3
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    --retry 3 --connect-timeout 20 --max-time 180 --output "$archive" "$url"
  printf '%s  %s\n' "$digest" "$archive" | sha256sum --check --strict
}

actionlint_archive="$directory/actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz"
fetch "https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}/actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz" \
  "$actionlint_archive" "$ACTIONLINT_SHA256"
tar -xzf "$actionlint_archive" -C "$directory" actionlint

zizmor_archive="$directory/zizmor-${ZIZMOR_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
fetch "https://github.com/zizmorcore/zizmor/releases/download/v${ZIZMOR_VERSION}/zizmor-x86_64-unknown-linux-gnu.tar.gz" \
  "$zizmor_archive" "$ZIZMOR_SHA256"
tar -xzf "$zizmor_archive" -C "$directory" zizmor

# Hadolint ships a bare executable; it is made executable only after its digest matches.
hadolint_download="$directory/hadolint-${HADOLINT_VERSION}-linux-x86_64"
fetch "https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/hadolint-linux-x86_64" \
  "$hadolint_download" "$HADOLINT_SHA256"
install -m 0755 "$hadolint_download" "$directory/hadolint"

"$directory/actionlint" -version
"$directory/zizmor" --version
"$directory/hadolint" --version
