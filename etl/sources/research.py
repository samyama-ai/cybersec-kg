"""The research layer: papers that mention a registry entry, from samyama-research-kit.

Two steps, so the build never needs the research kit:

    python -m etl.sources.research --run ../samyama-research-kit/runs/cybersec   # -> data/research/
    python -m etl.build                                                          # reads data/research/

`export` keeps only what the KG needs from a research run. No text a language
model wrote is copied; a link the linker found inside a model's extract is kept,
marked `llm-extract` (below), so it can be filtered out:

- `papers.jsonl`: each paper that links to at least one registry id, with its
  OpenAlex metadata (id, title, year, DOI, type, citation count, venue, open
  access URL), cleaned field by field (`research_clean`: titles, repository
  venues, corrections with evidence from `corrections.jsonl`, artifacts,
  duplicates marked `duplicate_of`, off-topic papers marked `off_topic`).
  OpenAlex metadata is CC0. Abstracts, summaries, keywords and the extracted
  methods, problems and results stay in the research snapshot.
- `links-cwe.jsonl`, `links-capec.jsonl`, `links-technique.jsonl`,
  `links-cve.jsonl`: the linker's matches (scripts/link_cybersec_registries.py
  in the research kit), one file per relationship, one match per line: paper,
  relationship, target id, the field the match was found in and the matched
  text. A link whose paper is not in the run's graph is left out, so every
  exported link has its paper.
- `meta.json`: which run, which linker commit, the measured precision, and
  how many records each cleaning rule changed.

`python -m etl.sources.research --run RUN --fetch-venues` first writes
`corrections.jsonl`: the hand-checked corrections and, for papers hosted in a
repository, the venue OpenAlex lists among the work's own locations.

`load_research` adds `(:Paper)` nodes and `(:Paper)-[:MENTIONS_CWE|MENTIONS_CAPEC|
MENTIONS_TECHNIQUE|MENTIONS_CVE]->` edges. Each edge carries `evidence`:

- `paper-text`: the match is in the paper's own title or abstract (as OpenAlex
  serves them); anyone can check it against the paper;
- `llm-extract`: the match is in a concept list a language model extracted from
  the paper (field `extract.*`). The text matched is real, but the list it was
  found in is a model's reading of the paper.

So `WHERE r.evidence = 'paper-text'` keeps the language model out of an answer.
A link says the paper *mentions* the entry, nothing more: not that the paper
attacks it, defends against it or measures it.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from ..model import Graph
from . import research_clean

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data" / "research"
PAPER_FIELDS = ("title", "year", "doi", "type", "cited_by", "venue", "oa_url")
RELS = {"MENTIONS_CWE": "CWE", "MENTIONS_CAPEC": "CAPEC", "MENTIONS_TECHNIQUE": "Technique", "MENTIONS_CVE": "CVE"}


LINK_FIELDS = ("paper", "rel", "target", "field", "matched", "match")


def links_file(rel: str) -> str:
    """The file a relationship's links are written to: MENTIONS_CWE -> links-cwe.jsonl."""
    return f"links-{rel.removeprefix('MENTIONS_').lower()}.jsonl"


def link_files(folder: Path) -> list[Path]:
    """The link files of an export: one per relationship, or the single links.jsonl of an older export."""
    split = sorted(folder.glob("links-*.jsonl"))
    return split or [folder / "links.jsonl"]


def evidence(field: str) -> str:
    return "llm-extract" if field.startswith("extract.") else "paper-text"


def _jsonl(path: Path) -> list[dict]:
    """One JSON object per line (UTF-8); blank lines are skipped, a bad line names its file and line."""
    rows = []
    with path.open(encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise ValueError(f"{path}:{n}: not JSON ({e.msg})") from None
    return rows


def _link(link: dict, where: str) -> dict:
    """The fields the KG keeps from one linker row, or a clear error naming what is missing or unknown."""
    missing = [k for k in LINK_FIELDS if k not in link]
    if missing:
        raise ValueError(f"{where}: link has no {', '.join(missing)}")
    if link["rel"] not in RELS:
        raise ValueError(f"{where}: unknown relationship {link['rel']!r} (expected one of {', '.join(RELS)})")
    return {k: link[k] for k in LINK_FIELDS}


def _works(run: Path) -> dict:
    """The run's work records by id (venue type, topics), or {} when the run has no works.json."""
    f = run / "works.json"
    return json.loads(f.read_text(encoding="utf-8")) if f.exists() else {}


def _papers(run: Path, wanted: set) -> list[dict]:
    papers = [{"id": n["id"], **{k: n[k] for k in PAPER_FIELDS if n.get(k) is not None}}
              for n in _jsonl(run / "graph" / "nodes.jsonl") if n.get("label") == "Paper" and n.get("id") in wanted]
    return sorted(papers, key=lambda p: p["id"])


def export(run: Path, out: Path = DATA, meta: dict | None = None) -> dict:
    src = run / "links" / "links.jsonl"
    links = [_link(link, f"{src} row {i}") for i, link in enumerate(_jsonl(src), 1)]
    papers = _papers(run, {link["paper"] for link in links})
    papers, cleaning = research_clean.clean(papers, _works(run),
                                            research_clean.read_corrections(out / "corrections.jsonl"))
    have = {p["id"] for p in papers}
    rows = sorted((link for link in links if link["paper"] in have),   # no link to a paper we do not export
                  key=lambda link: (link["paper"], link["rel"], link["target"], link["field"]))
    out.mkdir(parents=True, exist_ok=True)
    (out / "papers.jsonl").write_text("".join(json.dumps(p, sort_keys=True) + "\n" for p in papers),
                                      encoding="utf-8")
    for old in link_files(out):
        old.unlink(missing_ok=True)
    for rel in RELS:
        part = [link for link in rows if link["rel"] == rel]
        if part:
            (out / links_file(rel)).write_text("".join(json.dumps(link, sort_keys=True) + "\n" for link in part),
                                              encoding="utf-8")
    stats = {"papers": len(papers), "links": len(rows), "by_rel": dict(Counter(link["rel"] for link in rows)),
             "by_evidence": dict(Counter(evidence(link["field"]) for link in rows)), "cleaning": cleaning}
    if len(rows) < len(links):
        stats["links_without_paper"] = len(links) - len(rows)
    (out / "meta.json").write_text(json.dumps({**(meta or {}), **stats}, indent=2, sort_keys=True) + "\n",
                                   encoding="utf-8")
    return stats


def _add_link(seen: dict, link: dict) -> None:
    e = seen.setdefault((link["paper"], link["rel"], link["target"]), {"fields": [], "matched": [], "match": set()})
    e["fields"].append(link["field"])
    e["matched"].append(link["matched"])
    e["match"].add(link["match"])


def load_research(g: Graph, folder: Path = DATA) -> dict:
    """Paper nodes and MENTIONS_* edges, one edge per (paper, relationship, target).

    Edges are added as found; a link to an id the registries do not define is
    dropped later by the build, with the other dangling edges.
    """
    meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
    for p in _jsonl(folder / "papers.jsonl"):
        pid = p.pop("id")
        g.node("Paper", pid, source="openalex", **p)
    seen: dict[tuple, dict] = {}
    for src in link_files(folder):
        for i, raw in enumerate(_jsonl(src), 1):
            _add_link(seen, _link(raw, f"{src} row {i}"))
    for (paper, rel, target), e in seen.items():
        ev = sorted({evidence(f) for f in e["fields"]})
        g.edge(("Paper", paper), rel, (RELS[rel], target), source="research-kit-linker",
               fields=sorted(set(e["fields"])), matched=sorted(set(e["matched"])), match=sorted(e["match"]),
               # one paper-text match is enough for the link to stand without the model
               evidence="paper-text" if "paper-text" in ev else "llm-extract")
    return {"run": meta.get("run"), "linker_commit": meta.get("linker_commit"), "precision": meta.get("precision"),
            "papers": meta.get("papers"), "links": len(seen)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="research-kit run -> data/research/ (papers + registry links)")
    ap.add_argument("--run", type=Path, required=True, help="a research-kit run folder (has graph/ and links/)")
    ap.add_argument("--out", type=Path, default=DATA)
    ap.add_argument("--linker-commit", help="research-kit commit of scripts/link_cybersec_registries.py")
    ap.add_argument("--precision", help='measured link precision, e.g. "43/50 (seed 20261119)"')
    ap.add_argument("--fetch-venues", action="store_true",
                    help="first write <out>/corrections.jsonl: the hand corrections, and the venue OpenAlex lists "
                         "for each repository-hosted paper (queries api.openalex.org)")
    a = ap.parse_args(argv)
    if a.fetch_venues:
        src = a.run / "links" / "links.jsonl"
        papers = _papers(a.run, {r["paper"] for r in _jsonl(src)})
        rows = research_clean.HAND + research_clean.fetch_venues(papers, _works(a.run))
        a.out.mkdir(parents=True, exist_ok=True)
        (a.out / "corrections.jsonl").write_text("".join(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n"
                                                         for r in rows), encoding="utf-8")
    meta = {"run": a.run.name, "linker_commit": a.linker_commit, "precision": a.precision}
    print(json.dumps(export(a.run, a.out, meta), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
