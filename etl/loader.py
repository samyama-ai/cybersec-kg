"""Load step: a build, or a prebuilt snapshot, into a running Samyama Graph server.

    python -m etl.loader --snapshot cybersec-kg.sgsnap --url http://127.0.0.1:8080   # fastest: import, then schema
    python -m etl.loader --url http://127.0.0.1:8080 [--build build]                  # from build/*.jsonl over HTTP
    python -m etl.loader --schema-only --url http://127.0.0.1:8080                    # indexes on a graph already loaded

The full graph (1.2M nodes) is above a server's default tenant quota, so start
the engine with `--max-nodes unlimited --max-edges unlimited
--max-memory-bytes unlimited` (and `--import-max-bytes` above the snapshot's
size for `--snapshot`).

Order matters (measured on 1.14.0): constraints, lookup, full-text and
vector indexes first; nodes; edges; then everything below `@after-load` in
the schema, because a hierarchy index created on an empty graph stays empty.
Uses only the standard library, and sends rows in batches with UNWIND.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
import uuid
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BATCH = 500


def lit(v) -> str:
    """A Python value as a Cypher literal."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, str):
        return "'" + v.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n").replace("\r", "") + "'"
    if isinstance(v, list):
        return "[" + ", ".join(lit(x) for x in v if x is not None) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join(f"`{k}`: {lit(x)}" for k, x in v.items() if x is not None) + "}"
    raise TypeError(f"cannot write {type(v).__name__} as Cypher")


class EngineError(RuntimeError):
    """The engine answered, but with an error: an HTTP error status (`status`) or an `error` in the body."""

    def __init__(self, message: str, query: str, status: int | None = None):
        super().__init__(f"{f'{status}: ' if status else ''}{message}\n  query: {query[:300]}")
        self.message, self.status = message, status


class Client:
    def __init__(self, url: str, graph: str):
        self.url, self.graph = url.rstrip("/") + "/api/query", graph

    def run(self, query: str, params: dict | None = None) -> list:
        """Run one statement; `params` are bound by the engine ($name), never pasted into the text."""
        payload = {"query": query, "graph": self.graph}
        if params:
            payload["params"] = params
        body = json.dumps(payload).encode()
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                d = json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise EngineError(e.read().decode(errors="replace")[:400], query, e.code) from e
        if d.get("error"):
            raise EngineError(str(d["error"]), query)
        return d.get("records") or []


def import_snapshot(url: str, path: Path) -> dict:
    """POST a .sgsnap to /api/snapshot/import (multipart, field `file`)."""
    boundary = uuid.uuid4().hex
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{path.name}\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n").encode() + path.read_bytes() + f"\r\n--{boundary}--\r\n".encode()
    req = urllib.request.Request(url.rstrip("/") + "/api/snapshot/import", data=body,
                                 headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    try:
        with urllib.request.urlopen(req, timeout=3600) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"snapshot import refused, {e.code}: {e.read().decode()[:400]}") from e


def strip_comment(line: str) -> str:
    """`line` without a trailing `// comment`; a `//` inside a quoted string or backtick name is kept."""
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\" and quote != "`":
                i += 1                      # skip the escaped character
            elif ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
        elif line.startswith("//", i):
            return line[:i].rstrip()
        i += 1
    return line


def schema_statements(path: Path) -> tuple[list[str], list[str]]:
    """The schema file's statements, split at `// @after-load`. A statement ends at a `;` that ends its line,
    once any trailing `// comment` is removed (otherwise the next statement would be glued onto a comment)."""
    before, after, cur = [], [], None
    cur = before
    buf: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip() == "// @after-load":
            cur = after
            continue
        line = strip_comment(line)
        if not line.strip():
            continue
        buf.append(line)
        if line.rstrip().endswith(";"):
            cur.append(" ".join(buf).rstrip(";"))
            buf = []
    return before, after


def batches(rows: list, n: int = BATCH):
    for i in range(0, len(rows), n):
        yield rows[i:i + n]


def load(client: Client, build: Path, schema: Path) -> dict:
    before, after = schema_statements(schema)
    for s in before:
        client.run(s)
    t0 = time.time()
    by_labels: dict[tuple[str, ...], list[dict]] = defaultdict(list)
    for line in (build / "nodes.jsonl").open():
        n = json.loads(line)
        by_labels[tuple(n["labels"])].append(n["props"])
    for labels, rows in by_labels.items():
        lab = ":".join(labels)
        for chunk in batches(rows):
            client.run(f"UNWIND {lit(chunk)} AS r CREATE (n:{lab} {{id: r.id}}) SET n += r")
    t1 = time.time()
    by_shape: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for line in (build / "edges.jsonl").open():
        e = json.loads(line)
        by_shape[(e["src"][0], e["rel"], e["dst"][0])].append({"s": e["src"][1], "t": e["dst"][1], "p": e["props"]})
    for (sl, rel, dl), rows in by_shape.items():
        for chunk in batches(rows):
            client.run(f"UNWIND {lit(chunk)} AS r MATCH (a:{sl} {{id: r.s}}), (b:{dl} {{id: r.t}}) "
                       f"CREATE (a)-[e:{rel}]->(b) SET e += r.p")
    t2 = time.time()
    for s in after:
        client.run(s)
    nodes = client.run("MATCH (n) RETURN count(n)")[0][0]
    edges = client.run("MATCH ()-[e]->() RETURN count(e)")[0][0]
    return {"nodes": nodes, "edges": edges, "node_seconds": round(t1 - t0, 1),
            "edge_seconds": round(t2 - t1, 1), "after_load_seconds": round(time.time() - t2, 1)}


def apply_schema(client: Client, schema: Path) -> None:
    """The whole schema file, as after a snapshot import: the data is already in.

    An indexed snapshot (etl.snapshot --via) already carries its indexes; the
    engine accepts a repeated constraint but refuses a second hierarchy index
    of the same name, so that one refusal is not an error here.
    """
    before, after = schema_statements(schema)
    for s in before + after:
        try:
            client.run(s)
        except RuntimeError as e:
            if not (s.lstrip().upper().startswith("CREATE HIERARCHY INDEX") and "already exists" in str(e)):
                raise


def counts(client: Client) -> dict:
    return {"nodes": client.run("MATCH (n) RETURN count(n)")[0][0],
            "edges": client.run("MATCH ()-[e]->() RETURN count(e)")[0][0]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="load the cybersec KG into a Samyama Graph server")
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--graph", default="default")
    ap.add_argument("--build", type=Path, default=ROOT / "build", help="build directory to load from")
    ap.add_argument("--snapshot", type=Path, help="import this .sgsnap instead of loading the build")
    ap.add_argument("--schema-only", action="store_true", help="only create constraints and indexes")
    a = ap.parse_args(argv)
    client, schema = Client(a.url, a.graph), ROOT / "schema" / "cybersec_kg.cypher"
    t0 = time.time()
    if a.schema_only:
        apply_schema(client, schema)
        stats = counts(client)
    elif a.snapshot:
        got = import_snapshot(a.url, a.snapshot)
        t1 = time.time()
        apply_schema(client, schema)
        stats = {**counts(client), "import_seconds": round(t1 - t0, 1),
                 "schema_seconds": round(time.time() - t1, 1), "server": got}
    else:
        stats = load(client, a.build, schema)
    stats["total_seconds"] = round(time.time() - t0, 1)
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
