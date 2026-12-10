# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — interpreter-independent JSON nesting guard
"""Bound JSON nesting before invoking the interpreter's encoder or decoder."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator

MAX_PERSISTED_JSON_DEPTH = 512


class JsonDepthError(ValueError):
    """A JSON value exceeds the configured nesting limit."""


def _exceeds_json_depth(text: str, max_depth: int) -> bool:
    """Count active containers while respecting JSON string escapes."""
    depth = 0
    quoted = False
    escaped = False
    for character in text:
        if quoted:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                quoted = False
        elif character == '"':
            quoted = True
        elif character in "[{":
            depth += 1
            if depth > max_depth:
                return True
        elif character in "]}":
            depth = max(0, depth - 1)
    return False


def bounded_json_text(raw: str | bytes, *, max_depth: int = MAX_PERSISTED_JSON_DEPTH) -> str:
    """Decode the supported JSON encodings and enforce a container depth limit.

    The caller's JSON decoder still validates syntax, duplicate keys, and
    constants according to its document format.
    """
    text = raw if isinstance(raw, str) else raw.decode(json.detect_encoding(raw), "surrogatepass")
    if text.count("[") + text.count("{") > max_depth and _exceeds_json_depth(text, max_depth):
        raise JsonDepthError(f"JSON exceeds the {max_depth}-container nesting limit")
    return text


def check_json_value_depth(value: object, *, max_depth: int = MAX_PERSISTED_JSON_DEPTH) -> None:
    """Bound container nesting before encoding a persisted JSON value."""
    stack: list[Iterator[object]] = [iter((value,))]
    while stack:
        try:
            item = next(stack[-1])
        except StopIteration:
            stack.pop()
            continue
        children: Iterable[object]
        if isinstance(item, dict):
            children = item.values()
        elif isinstance(item, (list, tuple)):
            children = item
        else:
            continue
        if len(stack) > max_depth:
            raise JsonDepthError(f"JSON exceeds the {max_depth}-container nesting limit")
        stack.append(iter(children))
