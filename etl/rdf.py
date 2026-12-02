"""Write a build as RDF (Turtle), streaming, so memory stays flat.

    python -m etl.rdf --build build-full                          # -> build-full/cybersec-kg.ttl.gz
    python -m etl.rdf --build build-full --only-knowledge         # the registry layers without the
                                                                  # large inventories (NVD products, OSV)

`samyama convert x.sgsnap x.ttl` holds the whole output in memory and was
killed at 28.5 GB on the full graph (docs/engine-notes.md, item 12), so this
writes from nodes.jsonl / edges.jsonl line by line. It needs only the
standard library; rdflib is used by the tests to check that the output parses.

The mapping, kept deliberately plain:
- a node is `<https://samyama.ai/kg/cybersec/{Label}/{id}>`, where Label is its
  first (primary) label, the one edges.jsonl uses for its endpoints; it is
  typed `ck:{Label}` for each of its labels;
- a property is `ck:{name}` with a typed literal (xsd:integer, xsd:double,
  xsd:boolean, else a string); a list becomes one triple per distinct element
  (RDF has no duplicate triples, so a repeated value is written and counted
  once). NaN and
  infinities are written as the xsd:double lexical forms "NaN", "INF", "-INF";
- an edge is the triple `<src> ck:{TYPE} <dst>`;
- a label, property or edge type that is not a valid Turtle local name is
  written as a full IRI in the same namespace, percent-encoded.

Not carried, and counted under `dropped` in the report: node embeddings (768
floats each; the vectors are in the snapshot), nested values (a dict, or a list
inside a list), and edge properties. Turtle 1.1 has no way to annotate a triple
without reification, which would multiply the file several times; every edge's
provenance (`source`) is in the snapshot and the JSONL.

The Turtle and its report are each written to a temporary file next to the
output and renamed into place only when complete, so a failed run never leaves a
truncated file.
"""
from __future__ import annotations

import argparse
import gzip
import json
import math
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import quote

BASE = "https://samyama.ai/kg/cybersec/"
NS = "https://samyama.ai/ns/cybersec-kg#"
SKIP_PROPS = {"embedding"}
# the large inventories, left out by --only-knowledge
INVENTORY = {"CVE", "Product", "Vendor", "Package", "PackageRelease", "Advisory", "Ecosystem"}
# a conservative subset of Turtle's PN_LOCAL: ASCII letters, digits, '_' and '-' (no leading '-')
_LOCAL = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*")


def iri(label: str, ident: str) -> str:
    return f"<{BASE}{quote(str(label), safe='')}/{quote(str(ident), safe='')}>"


def term(name: str) -> str:
    """`ck:name` when name is a safe local name, else the full IRI in the ck namespace."""
    name = str(name)
    return f"ck:{name}" if _LOCAL.fullmatch(name) else f"<{NS}{quote(name, safe='')}>"


def literal(v) -> str:
    if isinstance(v, bool):
        return f'"{str(v).lower()}"^^xsd:boolean'
    if isinstance(v, int):
        return f'"{v}"^^xsd:integer'
    if isinstance(v, float):
        if math.isnan(v):
            return '"NaN"^^xsd:double'
        if math.isinf(v):
            return f'"{"INF" if v > 0 else "-INF"}"^^xsd:double'
        return f'"{v!r}"^^xsd:double'
    s = str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
    return f'"{s}"'


def _jsonl(path: Path):
    """(line number, record) for each non-blank line."""
    with path.open(encoding="utf-8") as f:
        for no, line in enumerate(f, 1):
            if line.strip():
                yield no, json.loads(line)


def write(build: Path, out: Path, only_knowledge: bool = False) -> dict:
    stats = {"nodes": 0, "edges": 0, "triples": 0, "skipped_nodes": 0, "skipped_edges": 0,
             "dropped": {"node embeddings": 0, "nested values": 0, "edge properties": 0}}
    keep: set[tuple[str, str]] | None = set() if only_knowledge else None
    tmp = out.with_name(out.name + ".tmp")
    try:
        with gzip.open(tmp, "wt", encoding="utf-8", compresslevel=6) as f:
            f.write(f"@prefix ck: <{NS}> .\n@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\n")
            for no, n in _jsonl(build / "nodes.jsonl"):
                if not n.get("labels"):
                    raise ValueError(f"nodes.jsonl line {no}: node has no labels")
                label, props = n["labels"][0], n["props"]
                if only_knowledge and label in INVENTORY:
                    stats["skipped_nodes"] += 1
                    continue
                if keep is not None:
                    keep.add((label, props["id"]))
                types = list(dict.fromkeys(term(l) for l in n["labels"]))
                parts = [f"a {', '.join(types)}"]
                count = len(types)
                for k, v in sorted(props.items()):
                    if k in SKIP_PROPS:
                        stats["dropped"]["node embeddings"] += 1
                        continue
                    vals = v if isinstance(v, list) else [v]
                    # one triple per distinct literal: ["a", "a"] is one triple in RDF, so it is written and counted once
                    flat = list(dict.fromkeys(literal(x) for x in vals
                                              if x is not None and not isinstance(x, (dict, list))))
                    stats["dropped"]["nested values"] += sum(isinstance(x, (dict, list)) for x in vals)
                    if flat:
                        parts.append(f"{term(k)} " + ", ".join(flat))
                        count += len(flat)
                f.write(f"{iri(label, props['id'])} " + " ;\n    ".join(parts) + " .\n")
                stats["nodes"] += 1
                stats["triples"] += count
            f.write("\n")
            for _, e in _jsonl(build / "edges.jsonl"):
                if keep is not None and (tuple(e["src"]) not in keep or tuple(e["dst"]) not in keep):
                    stats["skipped_edges"] += 1
                    continue
                f.write(f"{iri(*e['src'])} {term(e['rel'])} {iri(*e['dst'])} .\n")
                stats["edges"] += 1
                stats["triples"] += 1
                stats["dropped"]["edge properties"] += len(e.get("props") or {})
        os.replace(tmp, out)
    finally:
        tmp.unlink(missing_ok=True)
    stats["bytes"] = out.stat().st_size
    return stats


def write_report(out: Path, stats: dict) -> Path:
    """x.ttl.gz -> x.report.json next to the Turtle, through a temporary file like the Turtle itself."""
    report = out.with_suffix("").with_suffix(".report.json")
    tmp = report.with_name(report.name + ".tmp")
    try:
        tmp.write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, report)
    finally:
        tmp.unlink(missing_ok=True)
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="build -> Turtle (gzip), streaming")
    ap.add_argument("--build", type=Path, default=Path(os.environ.get("CYBERSEC_BUILD_DIR", "build")))
    ap.add_argument("--out", type=Path)
    ap.add_argument("--only-knowledge", action="store_true",
                    help="leave out CVE, product, vendor and OSV package/advisory nodes and their edges")
    a = ap.parse_args(argv)
    out = a.out or a.build / ("cybersec-kg-knowledge.ttl.gz" if a.only_knowledge else "cybersec-kg.ttl.gz")
    out.parent.mkdir(parents=True, exist_ok=True)
    t = time.time()
    stats = write(a.build, out, a.only_knowledge)
    stats["seconds"] = round(time.time() - t, 1)
    write_report(out, stats)
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
