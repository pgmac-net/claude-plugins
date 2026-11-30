"""Splitting long messages and naming incident channels."""

from __future__ import annotations

import re
from typing import Any

CHUNK = 3500


def chunks(text: str, size: int = CHUNK) -> list[str]:
    """Split a long message at line breaks where possible; a line longer than size is cut."""
    pieces = [line[i : i + size] for line in text.splitlines(keepends=True) for i in range(0, len(line), size)]
    parts, current = [], ""
    for piece in pieces:
        if len(current) + len(piece) > size:
            parts.append(current)
            current = ""
        current += piece
    if current:
        parts.append(current)
    return parts or [""]


def channel_name(incident: dict[str, Any], suffix: int = 0) -> str:
    """'inc-<number>-<slug>', or 'drill-…' for a drill; lower case, at most 80 characters."""
    prefix = "drill" if incident.get("drill") else "inc"
    # Drop '[DRILL]' and a leading 'Drill:' so the prefix is not repeated in the name.
    title = re.sub(r"^(?:\[drill\]\s*)?(?:drill\b[\s:-]*)?", "", str(incident.get("title", "")), flags=re.IGNORECASE)
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:40].strip("-") or "incident"
    name = f"{prefix}-{incident['number']}-{slug}"
    return (f"{name[:76]}-{suffix}" if suffix else name)[:80]
