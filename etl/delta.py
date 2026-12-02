"""Load only what a server is missing: the difference between two builds.

    python -m etl.delta --have build-core --want build-full                 # write build-delta/, report sizes
    python -m etl.delta --have build-core --want build-full --url http://host:port   # ...and load it

A server that already holds one build (for example the core graph, imported
from its .sgsnap) is brought up to another (the full graph) without
reloading what is there. Nodes and edges are written with MERGE, not
CREATE: an existing node gets the new or changed properties, a missing one
is created, and re-running after an interruption duplicates nothing.

The difference is computed from the two builds' JSONL files:
  - nodes in `want` but not in `have`               -> created
  - nodes in both whose properties differ           -> the differing properties set
  - edges likewise, keyed by (source, type, target)
Anything in `have` but not in `want` is reported, never deleted.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import defaultdict
from pathlib import Path

from .loader import Client, lit

BATCH = 500


def _nodes(path: Path):
    for line in (path / "nodes.jsonl").open():
        n = json.loads(line)
        yield (n["labels"][0], n["props"]["id"]), n


def _edges(path: Path):
    for line in (path / "edges.jsonl").open():
        e = json.loads(line)
        yield (e["src"][0], e["src"][1], e["rel"], e["dst"][0], e["dst"][1]), e


def diff(have: Path, want: Path, out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    stats = defaultdict(int)
    old = {k: n["props"] for k, n in _nodes(have)}
    with (out / "nodes.jsonl").open("w") as f:
        for k, n in _nodes(want):
            prev = old.pop(k, None)
            if prev is None:
                stats["nodes_new"] += 1
                f.write(json.dumps({"labels": n["labels"], "props": n["props"]}) + "\n")
            else:
                changed = {p: v for p, v in n["props"].items() if prev.get(p) != v}
                if changed:
                    stats["nodes_changed"] += 1
                    f.write(json.dumps({"labels": n["labels"], "props": {"id": n["props"]["id"], **changed}}) + "\n")
    stats["nodes_only_in_have"] = len(old)
    old_e = {k: e["props"] for k, e in _edges(have)}
    with (out / "edges.jsonl").open("w") as f:
        for k, e in _edges(want):
            prev = old_e.pop(k, None)
            if prev is None:
                stats["edges_new"] += 1
                f.write(json.dumps(e) + "\n")
            else:
                changed = {p: v for p, v in e["props"].items() if prev.get(p) != v}
                if changed:
                    stats["edges_changed"] += 1
                    f.write(json.dumps({**e, "props": changed}) + "\n")
    stats["edges_only_in_have"] = len(old_e)
    (out / "summary.json").write_text(json.dumps(dict(stats), indent=2) + "\n")
    return dict(stats)


def load_delta(client: Client, delta: Path, log=print) -> dict:
    t0 = time.time()
    groups = defaultdict(list)
    for line in (delta / "nodes.jsonl").open():
        n = json.loads(line)
        if len(n["labels"]) > 1:
            raise SystemExit(f"multi-label node in delta, not supported here: {n['labels']}")
        groups[n["labels"][0]].append(n["props"])
    done = 0
    for label, rows in groups.items():
        for i in range(0, len(rows), BATCH):
            client.run(f"UNWIND {lit(rows[i:i + BATCH])} AS r MERGE (n:{label} {{id: r.id}}) SET n += r")
            done += len(rows[i:i + BATCH])
            if done % 50000 < BATCH:
                log(f"  nodes {done:,}")
    t1 = time.time()
    shapes = defaultdict(list)
    for line in (delta / "edges.jsonl").open():
        e = json.loads(line)
        shapes[(e["src"][0], e["rel"], e["dst"][0])].append({"s": e["src"][1], "t": e["dst"][1], "p": e["props"]})
    done = 0
    for (sl, rel, dl), rows in shapes.items():
        for i in range(0, len(rows), BATCH):
            client.run(f"UNWIND {lit(rows[i:i + BATCH])} AS r MATCH (a:{sl} {{id: r.s}}), (b:{dl} {{id: r.t}}) "
                       f"MERGE (a)-[e:{rel}]->(b) SET e += r.p")
            done += len(rows[i:i + BATCH])
            if done % 100000 < BATCH:
                log(f"  edges {done:,}")
    nodes = client.run("MATCH (n) RETURN count(n)")[0][0]
    edges = client.run("MATCH ()-[e]->() RETURN count(e)")[0][0]
    return {"nodes": nodes, "edges": edges, "node_seconds": round(t1 - t0, 1), "edge_seconds": round(time.time() - t1, 1)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="bring a server from one build up to another")
    ap.add_argument("--have", type=Path, required=True, help="build the server already holds")
    ap.add_argument("--want", type=Path, required=True, help="build the server should hold")
    ap.add_argument("--out", type=Path, default=Path("build-delta"))
    ap.add_argument("--url", help="load the delta into this server (omit to only compute it)")
    ap.add_argument("--graph", default="default")
    a = ap.parse_args(argv)
    print(json.dumps(diff(a.have, a.want, a.out), indent=2))
    if a.url:
        got = load_delta(Client(a.url, a.graph), a.out, log=lambda m: print(m, flush=True))
        print(json.dumps(got, indent=2))
        # an edge whose endpoint is missing is skipped by MATCH without an error,
        # so the only proof of a complete load is that the counts match the build
        s = json.loads((a.want / "summary.json").read_text())
        want_n = sum(v for k, v in s["nodes"].items() if k != "SubTechnique")
        want_e = sum(s["edges"].values())
        ok = got["nodes"] >= want_n and got["edges"] >= want_e
        print(f"expected at least {want_n:,} nodes and {want_e:,} edges: {'OK' if ok else 'MISSING SOME'}")
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
