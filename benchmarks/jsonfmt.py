"""JSON for result files: valid JSON, one record per line, so a reviewer can read and diff it.

`json.dumps(x, indent=2)` puts every field of every record on its own line, so a
file of 100 query results runs to two thousand lines. `dumps` keeps the outer
structure spread out and writes each record on one line instead:

- an element of a list is always one line (a list is a list of records);
- a dict member that is a flat record (no dict or list inside it), or whose
  compact form fits in `width` characters, is one line;
- a bigger dict member is spread out, one member per line, by the same rules.

The output parses back to the same value as `json.dumps` would give.
"""
from __future__ import annotations

import json


def _flat(x) -> bool:
    vals = x.values() if isinstance(x, dict) else x
    return not any(isinstance(v, (dict, list)) for v in vals)


def _one(x, sort_keys: bool, default) -> str:
    return json.dumps(x, ensure_ascii=False, sort_keys=sort_keys, default=default, separators=(", ", ": "))


def dumps(x, width: int = 160, indent: int = 2, sort_keys: bool = False, default=None, _level: int = 0) -> str:
    pad, inner = " " * (indent * _level), " " * (indent * (_level + 1))
    if isinstance(x, list) and x:
        return "[\n" + ",\n".join(inner + _one(v, sort_keys, default) for v in x) + "\n" + pad + "]"
    if not isinstance(x, dict) or not x:
        return _one(x, sort_keys, default)
    lines = []
    for k in (sorted(x) if sort_keys else x):
        key = json.dumps(str(k), ensure_ascii=False) + ": "
        flat = _one(x[k], sort_keys, default)
        if not isinstance(x[k], (dict, list)) or _flat(x[k]) or len(inner) + len(key) + len(flat) <= width:
            lines.append(inner + key + flat)
        else:
            lines.append(inner + key + dumps(x[k], width, indent, sort_keys, default, _level + 1))
    return "{\n" + ",\n".join(lines) + "\n" + pad + "}"


def write(path, x, **kw) -> None:
    """`dumps` to `path` (UTF-8), with a final newline."""
    path.write_text(dumps(x, **kw) + "\n", encoding="utf-8")
