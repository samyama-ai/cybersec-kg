"""Is version V of a package inside an OSV affected range?

OSV ranges are lists of events (`introduced`, `fixed`, `last_affected`,
`limit`). Following the OSV schema, a version is affected by a range when,
walking the events in version order, the last `introduced` at or below V is
not followed by a `fixed` (or `limit`) at or below V, and V is not above a
`last_affected` that closes it. `introduced: "0"` means "from the first version".

Ordering: PyPI uses PEP 440 (`packaging`). Every other ecosystem uses a
SemVer-style key: numeric release parts compared as numbers, and a
pre-release tag ("-rc1", "-beta") sorting before the plain release. That is
exact for npm, crates.io and Go and close for Maven; `affected()` returns
None instead of guessing when a version cannot be parsed.
"""
from __future__ import annotations

import json
import re

try:
    from packaging.version import InvalidVersion, Version
except ImportError:  # the generic key still works without it
    Version = None
    InvalidVersion = ValueError


def key(version: str, ecosystem: str):
    if version == "0":
        return (-1,)
    if ecosystem == "PyPI" and Version is not None:
        try:
            return (0, Version(version))
        except InvalidVersion:
            return None
    v = version.strip().lstrip("vV")
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", v)
    if not m:
        return None
    release = tuple(int(x) for x in m[1].split("."))
    release = release + (0,) * (6 - len(release)) if len(release) < 6 else release
    rest = m[2].lstrip(".-+_")
    # SemVer: build metadata (+...) does not order; a pre-release sorts first
    if not rest or m[2].startswith("+"):
        tail = (1,)
    else:
        parts = tuple((0, int(t)) if t.isdigit() else (-1, t.lower()) for t in re.findall(r"\d+|[A-Za-z]+", rest))
        tail = (0,) + parts
    return (1, release, tail)


def affected(version: str, ranges: list[dict] | str | None, ecosystem: str) -> bool | None:
    """True / False, or None when the version or a range bound cannot be ordered."""
    if ranges is None:
        return None
    if isinstance(ranges, str):
        ranges = json.loads(ranges)
    kv = key(version, ecosystem)
    if kv is None:
        return None
    for r in ranges:
        events = []
        for e in r.get("events", []):
            (kind, val), = e.items()
            k = key(val, ecosystem)
            if k is None:
                return None
            events.append((k, {"introduced": 0, "fixed": 1, "limit": 1, "last_affected": 2}[kind], kind))
        state = False
        for k, _, kind in sorted(events, key=lambda t: (t[0], t[1])):
            if kind == "introduced" and k <= kv:
                state = True
            elif kind in ("fixed", "limit") and k <= kv:
                state = False
            elif kind == "last_affected" and k < kv:
                state = False
        if state:
            return True
    return False
