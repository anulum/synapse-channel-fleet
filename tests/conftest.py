# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — test collection boundary
"""Keep tests that need the tools environment out of the package test run.

``test_owner_mark_licences.py`` imports the REUSE library, which only the tools
lock installs. The package job does not collect it. The licence job, which
installs the tools lock, runs it by path, and the CI contract requires that.
"""

from typing import Any, get_type_hints

import pytest

collect_ignore = ["test_owner_mark_licences.py"]


def pytest_configure(config: pytest.Config) -> None:
    """Resolve Core event fields in their defining namespace for instrumented tests."""
    if not config.getoption("typeguard_packages", default=None):
        return

    from synapse_channel.core.persistence import StoredEvent
    from typeguard import (
        TypeCheckerCallable,
        TypeCheckError,
        TypeCheckMemo,
        check_type_internal,
        checker_lookup_functions,
    )

    # The default named-tuple checker evaluates Core's deferred payload
    # annotation in the calling Fleet module, where Any may be undefined.
    fields = get_type_hints(StoredEvent)

    def check_event(
        value: object, origin_type: Any, args: tuple[Any, ...], memo: TypeCheckMemo
    ) -> None:
        """Require a real event and preserve the active collection checking policy."""
        if not isinstance(value, StoredEvent):
            raise TypeCheckError("is not a StoredEvent")
        for name, annotation in fields.items():
            try:
                check_type_internal(getattr(value, name), annotation, memo)
            except TypeCheckError as exc:
                exc.append_path_element(f"attribute {name!r}")
                raise

    def lookup(
        origin_type: Any, args: tuple[Any, ...], extras: tuple[Any, ...]
    ) -> TypeCheckerCallable | None:
        """Leave every other type to the installed checkers."""
        return check_event if origin_type is StoredEvent else None

    checker_lookup_functions.insert(0, lookup)
    config.add_cleanup(lambda: checker_lookup_functions.remove(lookup))
