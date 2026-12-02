"""Reading, writing and running the catalog files, apart from the questions themselves.

Both catalog files are JSON with one entry per line: `questions.json` (the list
`samyama catalog-build` takes) and `cybersec.queries.json` (the blessed catalog
it writes: its top-level keys, then `"entries": [` with one entry per line).
An entry per line keeps a diff to the entries that changed and keeps either
file a few hundred lines long. `samyama catalog-build` writes the blessed file
indented; `python -m benchmarks.catalog.questions --layout FILE` rewrites it in
this layout, and refuses unless the result reads back as the same JSON.
"""
from __future__ import annotations

import json
import time
from pathlib import Path


def _line(value) -> str:
    return json.dumps(value, ensure_ascii=False)


def dumps(doc: list | dict) -> str:
    """`doc` as JSON with one entry per line: a list of entries, or an object whose `entries` is one."""
    if isinstance(doc, list):
        return "[\n" + ",\n".join(_line(e) for e in doc) + "\n]\n"
    head = [f"  {_line(k)}: {_line(v)}," for k, v in doc.items() if k != "entries"]
    body = ",\n".join("    " + _line(e) for e in doc.get("entries") or [])
    return "{\n" + "\n".join(head) + '\n  "entries": [\n' + body + ("\n" if body else "") + "  ]\n}\n"


def write(path: Path, doc: list | dict) -> None:
    text = dumps(doc)
    if json.loads(text) != doc:                       # the layout must not change a value
        raise SystemExit(f"{path}: the one-entry-per-line layout would change the catalog; not written")
    path.write_text(text, encoding="utf-8")


def relayout(path: Path) -> int:
    """Rewrite a catalog file (as `samyama catalog-build` left it) in the one-entry-per-line layout."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    write(path, doc)
    return len(doc if isinstance(doc, list) else doc.get("entries") or [])


def run(url: str, e: dict) -> tuple[int, float, str]:
    """Run one entry on a server: (rows, seconds, a note); rows is -1 when the query failed."""
    import urllib.error
    import urllib.request
    params = {p["name"]: p["sample"] for p in e["params"]}
    body = json.dumps({"query": e["cypher"], "graph": "default", "params": params}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/api/query", data=body, headers={"Content-Type": "application/json"})
    t = time.time()
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            d = json.loads(r.read())
    except urllib.error.HTTPError as ex:   # the engine's message is in the body
        return -1, time.time() - t, f"HTTP {ex.code}: {ex.read().decode('utf-8', errors='replace')}"[:300]
    except (urllib.error.URLError, OSError, ValueError) as ex:   # unreachable, timed out, or not JSON
        return -1, time.time() - t, f"{type(ex).__name__}: {ex}"[:300]
    if d.get("error"):
        return -1, time.time() - t, str(d["error"])[:300]
    return len(d.get("records") or []), time.time() - t, json.dumps((d.get("records") or [])[:2])[:160]
