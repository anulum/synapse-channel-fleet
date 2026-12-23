#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — fetch the published CSAF and CVSS schemas by digest
#
# Usage: tools/fetch_csaf_schemas.sh FOLDER
#
# OASIS and FIRST own these files, and this repository holds only its own work, so
# they are fetched from their publishers and refused when a byte differs.
set -euo pipefail

folder="${1:?the folder for the schemas}"
mkdir -p "$folder"
while read -r digest address; do
  file="$folder/${address##*/}"
  if ! printf '%s  %s\n' "$digest" "$file" | sha256sum --check --status 2>/dev/null; then
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
      --retry 3 --connect-timeout 20 --max-time 60 --output "$file" "$address"
    printf '%s  %s\n' "$digest" "$file" | sha256sum --check --strict
  fi
done <<'SCHEMAS'
29c114b35b0a30831f1674f2ab8b3ed9b2890cfeaa63b924ac6ed9d70ef44262 https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json
b2b587e5dfa6d9a4be89e25cb593df04f14e7ffbe8fe5b167ceee17b6097d919 https://www.first.org/cvss/cvss-v3.0.json
77ff3df106e4588e2bb5c9cf0237f962c62d35c5002443c4bf7cc7ca16ee171f https://www.first.org/cvss/cvss-v3.1.json
04040e0917f5b9162e529ca9cac8d69e42ec80b0cd2e2cdcbc004fe391f8c92c https://www.first.org/cvss/cvss-v4.0.json
SCHEMAS
