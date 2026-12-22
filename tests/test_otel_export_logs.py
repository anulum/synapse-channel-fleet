# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — synchronous export logging isolation
"""Exercise caller-safe logging with actual records, threads and exception unwinding."""

from __future__ import annotations

import logging
import threading

import pytest

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.otel_export_logs import safe_export_logs


def test_export_log_scope_preserves_other_threads_and_logger_settings(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Sanitize only the exporting thread and restore ordinary logger behavior."""
    logger = logging.getLogger("opentelemetry.exporter.otlp.proto.http.trace_exporter")
    previous_level = logger.level
    previous_handlers = tuple(logger.handlers)
    previous_filters = tuple(logger.filters)
    with safe_export_logs():
        try:
            raise ValueError("PRIVATE_EXCEPTION")
        except ValueError:
            logger.error("PRIVATE_REASON %s", "PRIVATE_ARGUMENT", exc_info=True, stack_info=True)
        worker = threading.Thread(target=logger.error, args=("other caller diagnostic",))
        worker.start()
        worker.join(timeout=HANG_GUARD_SECONDS)
        assert not worker.is_alive()
    logger.error("ordinary diagnostic after export")
    assert [record.getMessage() for record in caplog.records] == [
        "OTLP exporter reported a diagnostic",
        "other caller diagnostic",
        "ordinary diagnostic after export",
    ]
    guarded = caplog.records[0]
    assert guarded.levelno == logging.ERROR
    assert guarded.exc_info is None and guarded.exc_text is None and guarded.stack_info is None
    assert logger.level == previous_level and tuple(logger.handlers) == previous_handlers
    assert tuple(logger.filters) == previous_filters


def test_export_log_scope_unwinds_nested_filters_on_failure(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Remove both nested thread guards when a genuine caller exception propagates."""
    logger = logging.getLogger("opentelemetry.exporter.otlp.proto.http.trace_exporter")
    previous_filters = tuple(logger.filters)
    with pytest.raises(ValueError, match="owned export failure"):
        with safe_export_logs(), safe_export_logs():
            logger.error("PRIVATE_NESTED_REASON")
            raise ValueError("owned export failure")
    logger.error("ordinary diagnostic after failure")
    assert [record.getMessage() for record in caplog.records] == [
        "OTLP exporter reported a diagnostic",
        "ordinary diagnostic after failure",
    ]
    assert tuple(logger.filters) == previous_filters
