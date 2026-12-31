"""Process-lineage completeness in endpoint records, treating placeholders as missing."""
from __future__ import annotations

from telemetry import Record, is_present, text

LEVELS = {
    "process": ("File Name (custom)", "Process ID (custom)"),
    "parent": ("Parent Image File Name (custom)", "Parent Command Line (custom)"),
    "grandparent": ("Grandparent Image File Name (custom)", "Grandparent Command Line (custom)"),
}


def lineage(records: list[Record]) -> dict[str, int]:
    return {level: sum(all(is_present(text(r, f)) for f in fields) for r in records)
            for level, fields in LEVELS.items()}
