# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — executable cross-hub demo import boundary
"""Expose direct-script modules to in-process contract tests."""

from __future__ import annotations

import sys
from pathlib import Path

DEMO_DIR = Path(__file__).resolve().parents[1] / "demos" / "cross-hub"
if str(DEMO_DIR) not in sys.path:
    sys.path.insert(0, str(DEMO_DIR))

from partition_drill_io import (  # noqa: E402
    PartitionEvidenceError,
    publish_json,
    read_output,
    read_regular_bytes,
    sha256_file,
)
from partition_drill_phases import build_phase_evidence  # noqa: E402
from partition_drill_validate import build_parser, main  # noqa: E402

__all__ = [
    "DEMO_DIR",
    "PartitionEvidenceError",
    "build_parser",
    "build_phase_evidence",
    "main",
    "publish_json",
    "read_output",
    "read_regular_bytes",
    "sha256_file",
]
