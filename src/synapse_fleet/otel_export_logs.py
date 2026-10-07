# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — caller-safe synchronous OTLP diagnostics
"""Keep collector-controlled SDK diagnostics out of the operator response."""

from __future__ import annotations

import logging
import threading
from collections.abc import Iterator
from contextlib import contextmanager

_EXPORT_LOGGER = "opentelemetry.exporter.otlp.proto.http.trace_exporter"


class _CallerFilter(logging.Filter):
    """Replace SDK diagnostics from one export thread with authored text."""

    def __init__(self) -> None:
        """Bind the filter to the synchronous caller's thread."""
        super().__init__()
        self.thread_id = threading.get_ident()

    def filter(self, record: logging.LogRecord) -> bool:
        """Preserve other callers and remove untrusted text from this caller."""
        if record.thread == self.thread_id:
            record.msg = "OTLP exporter reported a diagnostic"
            record.args = ()
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
        return True


@contextmanager
def safe_export_logs() -> Iterator[None]:
    """Bound synchronous SDK logging to fixed operator-safe diagnostics.

    Yields
    ------
    None
        Export scope with a thread-specific filter on the OTLP trace logger.

    Notes
    -----
    Other threads retain their original records. The filter is removed on
    both successful return and exception; logger handlers and levels remain
    under their existing application's control.
    """
    logger = logging.getLogger(_EXPORT_LOGGER)
    guard = _CallerFilter()
    logger.addFilter(guard)
    try:
        yield
    finally:
        logger.removeFilter(guard)
