"""Tool 13, `research_papers`: the papers that mention a CVE, CWE, CAPEC pattern or ATT&CK technique.

Kept apart from `mcp_server.tools` (which re-exports it) and built on the same
helpers there: strict id patterns, bound parameters, `_rows` and `_not_found`.
The import goes one way only: this module imports `mcp_server.tools` at load,
and `tools` imports this module lazily, on the first `tools.research_papers`,
so either can be imported first.
"""
from __future__ import annotations

import json
import re

from etl.loader import Client
from mcp_server.tools import CVE, CWE, MAX_ROWS, TECHNIQUE, BadArgument, _not_found, _rows

CAPEC = re.compile(r"^CAPEC-\d{1,5}$")

ROUTE_CAP = 1000   # links read per route at most; the whole research layer has 506

# Routes from an entry to the papers that mention it, most direct first. Each
# query returns distinct (paper id, title, year, doi, cited_by, duplicate_of,
# off_topic, the entry the paper mentions, matched text, evidence) rows, at
# most ROUTE_CAP, and takes
# $id and $evidence. DISTINCT: two paths to the same mention (a CVE with two
# weaknesses that share an attack pattern) are one link.
_PAPER = (f"DISTINCT p.id, p.title, p.year, p.doi, p.cited_by, p.duplicate_of, p.off_topic, x.id, r.matched, "
          f"r.evidence LIMIT {ROUTE_CAP}")
_EV = "r.evidence IN $evidence"
RESEARCH_ROUTES = {
    "CVE": [
        ("mentions it", f"MATCH (p:Paper)-[r:MENTIONS_CVE]->(x:CVE {{id: $id}}) WHERE {_EV} RETURN {_PAPER}"),
        ("its weakness", f"MATCH (:CVE {{id: $id}})-[:HAS_WEAKNESS]->(x:CWE)<-[r:MENTIONS_CWE]-(p:Paper) "
                         f"WHERE {_EV} RETURN {_PAPER}"),
        ("its ATT&CK technique (CTID)", f"MATCH (:CVE {{id: $id}})-[m:MAPS_TO_TECHNIQUE]->(x:Technique)"
                                        f"<-[r:MENTIONS_TECHNIQUE]-(p:Paper) WHERE m.source = 'ctid-mappings' "
                                        f"AND {_EV} RETURN {_PAPER}"),
        ("an attack pattern on its weakness", f"MATCH (:CVE {{id: $id}})-[:HAS_WEAKNESS]->(:CWE)-[:EXPLOITED_BY]->"
                                              f"(x:CAPEC)<-[r:MENTIONS_CAPEC]-(p:Paper) WHERE {_EV} RETURN {_PAPER}"),
    ],
    "Technique": [
        ("mentions it", f"MATCH (p:Paper)-[r:MENTIONS_TECHNIQUE]->(x:Technique {{id: $id}}) WHERE {_EV} "
                        f"RETURN {_PAPER}"),
        ("a sub-technique", f"MATCH (p:Paper)-[r:MENTIONS_TECHNIQUE]->(x:Technique)-[:CHILD_OF]->"
                            f"(:Technique {{id: $id}}) WHERE {_EV} RETURN {_PAPER}"),
        ("an attack pattern that maps to it", f"MATCH (p:Paper)-[r:MENTIONS_CAPEC]->(x:CAPEC)-[:MAPS_TO_TECHNIQUE]->"
                                              f"(:Technique {{id: $id}}) WHERE {_EV} RETURN {_PAPER}"),
    ],
    "CWE": [
        ("mentions it", f"MATCH (p:Paper)-[r:MENTIONS_CWE]->(x:CWE {{id: $id}}) WHERE {_EV} RETURN {_PAPER}"),
        ("an attack pattern on it", f"MATCH (:CWE {{id: $id}})-[:EXPLOITED_BY]->(x:CAPEC)<-[r:MENTIONS_CAPEC]-"
                                    f"(p:Paper) WHERE {_EV} RETURN {_PAPER}"),
    ],
    "CAPEC": [
        ("mentions it", f"MATCH (p:Paper)-[r:MENTIONS_CAPEC]->(x:CAPEC {{id: $id}}) WHERE {_EV} RETURN {_PAPER}"),
        ("its ATT&CK technique", f"MATCH (:CAPEC {{id: $id}})-[:MAPS_TO_TECHNIQUE]->(x:Technique)"
                                 f"<-[r:MENTIONS_TECHNIQUE]-(p:Paper) WHERE {_EV} RETURN {_PAPER}"),
    ],
}


def _flag(value, name: str) -> bool:
    """A yes/no argument: a boolean, 0 or 1, or the words true/false/yes/no; anything else is refused."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str) and value.strip().lower() in ("true", "false", "yes", "no", "1", "0"):
        return value.strip().lower() in ("true", "yes", "1")
    raise BadArgument(f"{name} must be true or false")


def research_papers(client: Client, entry_id: str, paper_text_only: bool = False, limit: int = 25) -> dict:
    """Papers about a CVE, CWE, CAPEC pattern or ATT&CK technique, and the route that connects them.

    A link means the paper mentions the entry (by id or official name), found by
    the research kit's linker; 43 of 50 links were right on a hand-checked
    sample. `paper_text_only` keeps only links found in the paper's own title or
    abstract, leaving out those found in a language model's extract.

    Per route, `links` counts the distinct links the route found, `papers` the
    distinct papers among them, and `new_papers` those no earlier route had
    reached (each paper is listed once, under the first route that reaches
    it); `truncated` is true if the route reached ROUTE_CAP links, so it may
    have more. Each paper carries `duplicate_of` (the id of the record kept
    for the same work, else None) and `off_topic` (true for a paper that is
    not about security, matched on a word with another meaning, else None),
    as the cleaned paper metadata marks them; the release snapshot of
    2026-11-26 predates the cleaning, so there both are None.
    """
    raw = entry_id.strip().upper() if isinstance(entry_id, str) else ""   # None or a number: the plain refusal below
    for label, pattern in (("CVE", CVE), ("CWE", CWE), ("CAPEC", CAPEC), ("Technique", TECHNIQUE)):
        if pattern.match(raw):
            break
    else:
        raise BadArgument("entry_id must be a CVE (CVE-2021-44228), CWE (CWE-79), CAPEC (CAPEC-66) "
                          "or ATT&CK technique (T1190) id")
    try:
        if isinstance(limit, bool) or float(limit) != int(float(limit)):
            raise ValueError
        limit = max(1, min(int(float(limit)), MAX_ROWS))
    except (TypeError, ValueError, OverflowError):
        raise BadArgument(f"limit must be a whole number from 1 to {MAX_ROWS}") from None
    paper_text_only = _flag(paper_text_only, "paper_text_only")
    if not _rows(client, f"MATCH (n:{label} {{id: $id}}) RETURN n.id", {"id": raw}):
        return _not_found(label, raw)
    params = {"id": raw, "evidence": ["paper-text"] if paper_text_only else ["paper-text", "llm-extract"]}
    papers: dict[str, dict] = {}
    routes = []
    for route, query in RESEARCH_ROUTES[label]:
        rows = _rows(client, query, params)
        links = {(row[0], row[7], json.dumps(row[8], sort_keys=True), row[9]): row
                 for row in rows}   # distinct, also if DISTINCT is ignored
        before = set(papers)
        for pid, title, year, doi, cited, dup, off, via, matched, ev in links.values():
            p = papers.setdefault(pid, {"paper": pid, "title": title, "year": year, "doi": doi, "cited_by": cited,
                                        "duplicate_of": dup, "off_topic": off, "route": route, "mentions": []})
            if p["route"] == route:
                p["mentions"].append({"entry": via, "matched": matched, "evidence": ev})
        found = {k[0] for k in links}
        routes.append({"route": route, "links": len(links), "papers": len(found), "new_papers": len(found - before),
                       "truncated": len(rows) >= ROUTE_CAP})
    rank = {r: i for i, (r, _) in enumerate(RESEARCH_ROUTES[label])}
    ordered = sorted(papers.values(), key=lambda p: (rank[p["route"]], -(p["cited_by"] or 0), p["paper"]))
    for p in ordered:
        p["mentions"].sort(key=lambda m: m["entry"])
    return {"found": True, "entry": raw, "label": label, "paper_text_only": paper_text_only,
            "papers_total": len(ordered), "routes": routes, "papers": ordered[:limit],
            "note": "a link means the paper mentions the entry, not that it attacks, defends or measures it"}
