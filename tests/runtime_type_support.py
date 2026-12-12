# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — assertions for intentionally invalid API arguments
"""Exercise production error handling for invalid arguments."""

import os
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from pathlib import Path

import pytest
from typeguard import suppress_type_checks


@contextmanager
def raises_for_invalid_argument(
    error: type[Exception], *, match: str, untyped: bool
) -> Iterator[None]:
    """Assert a production error, bypassing instrumentation only for a wrong-typed call."""
    checks = suppress_type_checks() if untyped else nullcontext()
    with checks, pytest.raises(error, match=match):
        yield


def change_file_mtime_after_fstat(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Change the file's actual modification time after the first descriptor observation."""
    original = path.stat()
    stat_descriptor = os.fstat
    changed = False

    def observe(descriptor: int) -> os.stat_result:
        nonlocal changed
        current = stat_descriptor(descriptor)
        if not changed and os.path.samestat(current, original):
            os.utime(path, ns=(current.st_atime_ns, current.st_mtime_ns + 1_000_000))
            changed = True
        return current

    monkeypatch.setattr(os, "fstat", observe)
