# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — ClusterFuzzLite build image, pinned by digest (OSS-Fuzz Python builder)
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:305dcef4d002898941a92580ab0014cacecf6a6ea368abc9a9707cbf979e1c9d
COPY . $SRC/synapse-channel-fleet
WORKDIR $SRC/synapse-channel-fleet
COPY .clusterfuzzlite/build.sh $SRC/
