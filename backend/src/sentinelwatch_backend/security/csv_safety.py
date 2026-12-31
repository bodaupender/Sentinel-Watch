"""Cell sanitisation for CSV exports.

Spreadsheet applications evaluate cells that start with a formula marker.
Untrusted telemetry (process command lines, event messages, alert summaries,
actor names) must never be written as an executable formula. Prefixing the
value with a single quote keeps it as text in Excel, LibreOffice and Sheets.
"""

from __future__ import annotations

from typing import Any

DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_value(value: Any) -> Any:
    """Return a CSV-safe cell.

    Numeric cells are returned unchanged so numeric columns stay numeric.
    Strings that start with a formula marker are prefixed with ``'``.
    """
    if value is None:
        return ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value
    text = str(value)
    if text and text[0] in DANGEROUS_PREFIXES:
        return "'" + text
    return text


def sanitize_csv_row(values: list[Any] | tuple[Any, ...]) -> list[Any]:
    return [sanitize_csv_value(value) for value in values]
