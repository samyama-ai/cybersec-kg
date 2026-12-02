"""Turn a build into a Samyama snapshot (.sgsnap) offline, with no server.

    python -m etl.snapshot                                   # build/ -> build/cybersec-kg.sgsnap
    python -m etl.snapshot --build build-full --out cybersec-kg-full.sgsnap --samyama /path/to/samyama

Loading 1.2M nodes into a running server over HTTP takes minutes and needs
lifted tenant quotas; exporting the snapshot then needs that server to stay
up. The engine's own `samyama convert` reads Neo4j `apoc.export.json` lines
and writes a snapshot directly, so this writes the build in that shape and
hands it over:

  1. nodes.jsonl / edges.jsonl  ->  one JSON-lines file in apoc form
     (numeric ids assigned in file order, so the same build gives the same file),
     with the vectors from `etl.embed` attached as `embedding` when
     <build>/embeddings.jsonl exists. Each node's text is checked against the
     hash `etl.embed` recorded for it: a node with text but no vector, or a
     vector made from other text, fails the command (rebuilt without re-running
     `etl.embed`), unless --allow-stale-embeddings makes it a warning;
  2. `samyama convert <that> <out.sgsnap> --report <out>.report.json`;
  3. the converter's report is checked: its node and edge counts must equal
     the build's, and the only thing it may drop is the engine's own edge
     creation time (a snapshot does not carry it, and the build has none to
     lose). Anything else dropped, or any count mismatch, fails the command.

Indexes are not part of this snapshot: run the schema file after importing it
(`python -m etl.loader --schema-only`), which also creates the hierarchy index.
With `--via URL` (an empty engine started with unlimited quotas), the snapshot
is imported there, the schema applied, and the engine's own export written
back to --out: one file that a plain import loads with its constraints, full-
text and vector indexes declared. That is the file to publish.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from .embed import LABELS, document_text, text_hash

# The engine stamps each edge with its creation time on import; a snapshot does
# not store it. The build carries no such time, so nothing of ours is lost.
ALLOWED_DROPS = {"edge_creation_timestamps"}


def load_embeddings(build: Path) -> dict[tuple[str, str], list[float]]:
    """Vectors written by etl.embed, keyed by (label, id); empty when it has not run."""
    f = build / "embeddings.jsonl"
    if not f.exists():
        return {}
    out = {}
    with f.open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                e = json.loads(line)
                out[(e["label"], e["id"])] = e["embedding"]
    return out


def load_text_hashes(build: Path) -> dict[str, dict[str, str]] | None:
    """The text hashes etl.embed recorded, by label then id; None when embeddings.meta.json predates them."""
    f = build / "embeddings.meta.json"
    meta = json.loads(f.read_text(encoding="utf-8")) if f.exists() else {}
    h = meta.get("text_sha256") if isinstance(meta, dict) else None
    return h if isinstance(h, dict) else None


def _stale(label: str, ident, props: dict, has_vector: bool, hashes: dict) -> str | None:
    """Why this node's vector does not match its text ("new" or "changed"), or None when it does."""
    t = document_text(label, props) if label in LABELS else None
    if t is None:
        return "changed" if has_vector else None          # e.g. a CVE that has left KEV
    if not has_vector:
        return "new"
    return None if (hashes.get(label) or {}).get(ident) == text_hash(t) else "changed"


def _lines(path: Path):
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def write_apoc(build: Path, dest: Path, log=lambda m: None, allow_stale: bool = False) -> tuple[int, int]:
    """Write the build as apoc JSON lines; every vector in embeddings.jsonl must land on a node of the build,
    and (when etl.embed recorded text hashes) every vector must be from the node's current text."""
    ids: dict[tuple[str, str], int] = {}
    labels_of: list[list[str]] = []
    vectors = load_embeddings(build)
    hashes = load_text_hashes(build) if vectors else None
    if vectors and hashes is None:
        log("WARNING: embeddings.meta.json has no text hashes (written before they were recorded), so stale "
            "vectors cannot be detected; run `python -m etl.embed` again to record them")
    stale: dict[str, list] = {"new": [], "changed": []}
    edges = attached = 0
    with dest.open("w", encoding="utf-8") as out:
        for n in _lines(build / "nodes.jsonl"):
            i = len(labels_of)
            key = (n["labels"][0], n["props"]["id"])
            ids[key] = i
            labels_of.append(n["labels"])
            props = n["props"]
            why = _stale(key[0], key[1], props, key in vectors, hashes) if hashes is not None else None
            if why:
                stale[why].append(key)
            if key in vectors:
                props = {**props, "embedding": vectors[key]}
                attached += 1
            out.write(json.dumps({"type": "node", "id": str(i), "labels": n["labels"], "properties": props},
                                 ensure_ascii=False) + "\n")
        stray = sorted(k for k in vectors if k not in ids)
        if stray:
            raise SystemExit(f"{len(stray):,} embedding(s) match no node of this build (first: {stray[:3]}); "
                             f"{build / 'embeddings.jsonl'} is from another build: run `python -m etl.embed` again")
        if stale["new"] or stale["changed"]:
            msg = (f"embeddings are stale: {len(stale['new']):,} node(s) with text but no vector "
                   f"(first: {stale['new'][:3]}), {len(stale['changed']):,} vector(s) made from text that has "
                   f"since changed (first: {stale['changed'][:3]}); run `python -m etl.embed` again")
            if not allow_stale:
                raise SystemExit(msg + ", or pass --allow-stale-embeddings")
            log("WARNING: " + msg)
        if vectors:
            log(f"embeddings: {attached:,} attached")
        for e in _lines(build / "edges.jsonl"):
            s, t = ids[tuple(e["src"])], ids[tuple(e["dst"])]   # build.py already dropped dangling edges
            out.write(json.dumps({"type": "relationship", "id": str(edges), "label": e["rel"],
                                  "start": {"id": str(s), "labels": labels_of[s]},
                                  "end": {"id": str(t), "labels": labels_of[t]},
                                  "properties": e["props"]}, ensure_ascii=False) + "\n")
            edges += 1
    return len(labels_of), edges


def find_samyama(given: str | None) -> str:
    exe = given or os.environ.get("SAMYAMA_BIN") or shutil.which("samyama")
    if not exe:
        raise SystemExit("no samyama binary: pass --samyama, set SAMYAMA_BIN, or put it on PATH")
    return exe


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="build -> .sgsnap, offline")
    ap.add_argument("--build", type=Path, default=Path(os.environ.get("CYBERSEC_BUILD_DIR", "build")))
    ap.add_argument("--out", type=Path, help="default: <build>/cybersec-kg.sgsnap")
    ap.add_argument("--samyama", help="path to the samyama binary (default: $SAMYAMA_BIN or PATH)")
    ap.add_argument("--keep-json", action="store_true", help="keep the intermediate apoc JSON file")
    ap.add_argument("--via", metavar="URL", help="an EMPTY engine: import, apply the schema, export the indexed snapshot")
    ap.add_argument("--allow-stale-embeddings", action="store_true",
                    help="warn, not fail, when a vector is missing or was made from text that has since changed")
    a = ap.parse_args(argv)
    exe = find_samyama(a.samyama)
    out = a.out or a.build / "cybersec-kg.sgsnap"
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".apoc.json")
    report = out.with_suffix(".report.json")

    t0 = time.time()
    try:
        n, e = write_apoc(a.build, tmp, log=lambda m: print(m, flush=True), allow_stale=a.allow_stale_embeddings)
        print(f"apoc json: {n:,} nodes, {e:,} edges, {tmp.stat().st_size / 1e6:,.0f} MB, {time.time() - t0:.0f} s",
              flush=True)
        t1 = time.time()
        r = subprocess.run([exe, "convert", str(tmp), str(out), "--report", str(report)])
    finally:
        if not a.keep_json:
            tmp.unlink(missing_ok=True)
    if r.returncode != 0:
        print(f"samyama convert failed with exit code {r.returncode}", file=sys.stderr)
        return r.returncode
    rep = json.loads(report.read_text(encoding="utf-8"))
    got = _counts(rep)
    print(f"convert: {time.time() - t1:.0f} s; {out} {out.stat().st_size / 1e6:,.0f} MB; report {report}")
    if got != (n, e):
        print(f"MISMATCH: build has {n:,} nodes / {e:,} edges, snapshot reports {got}", file=sys.stderr)
        return 1
    lost = [d for side in ("input", "output") for d in ((rep.get(side) or {}).get("report") or {}).get("dropped", [])
            if d.get("what") not in ALLOWED_DROPS]
    if lost:
        print(f"the conversion dropped data: {lost}", file=sys.stderr)
        return 1
    print(f"OK: snapshot holds {n:,} nodes and {e:,} edges, as the build does")
    if a.via:
        return with_indexes(a.via, out, n, e)
    return 0


def with_indexes(url: str, snap: Path, n: int, e: int) -> int:
    """Import into an empty engine, apply the schema, and replace `snap` with the engine's export."""
    import urllib.request
    from .loader import ROOT, Client, apply_schema, counts, import_snapshot
    with urllib.request.urlopen(url.rstrip("/") + "/api/status", timeout=30) as r:
        status = json.loads(r.read())
    empty = _is_empty(status)
    if empty is None:
        print(f"{url}/api/status gives no storage node and edge counts; cannot confirm the engine is empty",
              file=sys.stderr)
        return 1
    if not empty:
        print(f"{url} is not empty ({status['storage']}); start a fresh engine", file=sys.stderr)
        return 1
    t0 = time.time()
    import_snapshot(url, snap)
    client = Client(url, "default")
    apply_schema(client, ROOT / "schema" / "cybersec_kg.cypher")
    got = counts(client)
    if (got["nodes"], got["edges"]) != (n, e):
        print(f"MISMATCH after import: {got}", file=sys.stderr)
        return 1
    req = urllib.request.Request(url.rstrip("/") + "/api/snapshot/export", data=b"", method="POST")
    tmp = snap.with_suffix(".indexed.sgsnap")
    try:
        with urllib.request.urlopen(req, timeout=3600) as r, tmp.open("wb") as f:
            header, expected = r.headers.get("x-samyama-export-dropped"), r.headers.get("content-length")
            shutil.copyfileobj(r, f)
        problem = _export_problem(header, expected, tmp.stat().st_size)
        if problem:
            print(f"the export is not usable: {problem}", file=sys.stderr)
            return 1
        tmp.replace(snap)
    finally:
        tmp.unlink(missing_ok=True)
    print(f"indexed: {snap} {snap.stat().st_size / 1e6:,.0f} MB in {time.time() - t0:.0f} s, schema applied before export")
    return 0


def _is_empty(status: dict) -> bool | None:
    """True / False from /api/status's storage counts; None when they are missing, so the check fails closed."""
    st = status.get("storage") if isinstance(status, dict) else None
    n, e = (st.get("nodes"), st.get("edges")) if isinstance(st, dict) else (None, None)
    if not isinstance(n, int) or not isinstance(e, int):
        return None
    return n == 0 and e == 0


def _export_problem(dropped_header: str | None, content_length: str | None, size: int) -> str | None:
    """Why an export download cannot be published, or None. The engine always sends the loss header."""
    if dropped_header is None:
        return "no x-samyama-export-dropped header, so what it dropped is unknown"
    try:
        dropped = json.loads(dropped_header)
        lost = [d for d in dropped if d.get("what") not in ALLOWED_DROPS]
    except (ValueError, TypeError, AttributeError):
        return f"unreadable x-samyama-export-dropped header: {dropped_header[:200]!r}"
    if lost:
        return f"the export dropped data: {lost}"
    if size == 0:
        return "the download is empty"
    if content_length is not None and content_length.isdigit() and int(content_length) != size:
        return f"downloaded {size:,} bytes of {int(content_length):,}"
    return None


def _counts(rep: dict) -> tuple[int, int] | None:
    """Node and edge counts from the write side of a convert report."""
    w = (rep.get("output") or {}).get("report") or {}
    n, e = w.get("nodes"), w.get("edges")
    return (n, e) if isinstance(n, int) and isinstance(e, int) else None


if __name__ == "__main__":
    sys.exit(main())
