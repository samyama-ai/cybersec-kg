"""Field-level cleaning of the research layer's paper metadata (OpenAlex, as the run fetched it).

`etl.sources.research.export` calls `clean` on the exported papers. No paper is
added or removed, so the graph keeps its node and edge counts; only properties
change. Each rule below was measured on the 2026-11-19 run (417 papers) and is
counted again on every export, in `meta.json` under `cleaning`:

- titles: a trailing full stop, a space before a colon, a missing space after
  one, a leading emoji, a trailing "[Dataset/Tool Paper]" or "- Technical
  report" tag are removed (`TITLE_RULES`);
- a venue that is a repository (OpenAlex source type `repository`: arXiv,
  Zenodo, Figshare, HAL, a university portal) moves to `repository`, and
  `venue` is left empty unless a correction names the real venue;
- `corrections.jsonl` (beside the export) holds per-record corrections, each
  with its evidence: the venue OpenAlex lists among the work's own locations
  (`fetch_venues`), and a short list checked by hand (`HAND`);
- a research artifact (OpenAlex type `software` or `dataset`, or "artifact"
  in the title) is typed `artifact`; the OpenAlex type is kept in
  `openalex_type`;
- an `oa_url` that is another exported record's DOI is replaced by the arXiv
  PDF of the record's own arXiv DOI, or dropped;
- duplicates (`duplicate_of`): the same work under two OpenAlex ids (preprint
  and published version, a repository copy, an extended report). The record
  kept as the work is the one with a venue, then a DOI, then not a preprint,
  then more citations;
- off topic (`off_topic: true`): every paper whose OpenAlex primary topic is
  not a security topic (`review_shortlist`, 81 of 417) was read by hand;
  `OFF_TOPIC` lists the ones that are not about security and why the linker
  matched them.

Duplicates and off-topic papers stay in the graph, marked, so the counts do
not change; DATASET_CARD.md lists them as known limitations.
"""
from __future__ import annotations

import difflib
import json
import re
import unicodedata
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

TITLE_RULES = [   # (name, pattern, replacement)
    ("leading emoji", re.compile(r"^[^\w\"'(\[]+(?=\w)"), ""),
    ("trailing tag", re.compile(r"\s*(?::\s*\[[^\]]+\]|\s-\s*Technical report)$", re.I), ""),
    ("space before colon", re.compile(r"\s+:\s*"), ": "),
    ("no space after colon", re.compile(r"(?<=[a-z]):(?=[A-Z])"), ": "),
    ("trailing full stop", re.compile(r"(?<![.\s])\.$"), ""),
]
VERSION_MARK = re.compile(r"\s*\((?:extended (?:report|version)|full version)\)\s*$", re.I)
SECURITY_TOPIC = re.compile(r"secur|attack|malware|adversar|crypt|privacy|authenticat|intrusion|phishing|forensic|"
                            r"cyber|vulnerab|access control|spam", re.I)
ARXIV_DOI = re.compile(r"10\.48550/arxiv\.(\d{4}\.\d{4,5})", re.I)

# Read by hand from the 81 papers of `review_shortlist`; the reason is the word the linker matched.
OFF_TOPIC = {
    "W2146491924": "network-on-chip fault tolerance; 'buffer overflow' is a router buffer",
    "W2150662965": "persistent-memory programming; 'memory safety' means pointer safety in non-volatile heaps",
    "W2606413522": "graph processing; 'phi' is the Intel Xeon Phi",
    "W2794992746": "API misuse in code examples; 'stack overflow' is the Q&A site",
    "W2972371309": "control theory survey; 'process control' is the engineering field",
    "W4389636360": "computational social science; 'CSS' is that field",
    "W4390538036": "laser materials processing; 'CSS' is not cascading style sheets",
    "W4393152795": "LLM code generation; 'stack overflow' is the Q&A site",
    "W4412158322": "LLM hallucination survey; 'generate content' is not the ATT&CK technique",
    "W4412722572": "radio localisation of LTE devices; 'location tracking' is positioning",
    "W4417268856": "token compression for multimodal LLMs; 'quadratic complexity' is attention cost",
    "W7117109273": "Ruby developer questions; 'stack overflow' is the Q&A site",
}

# Corrections checked by hand; `fetch_venues` adds OpenAlex's own venue for repository-hosted works.
HAND = [
    {"id": "W2134101189", "field": "year", "value": 2012, "was": None,
     "evidence": "USENIX Security 2012: https://www.usenix.org/conference/usenixsecurity12/technical-sessions/"
                 "presentation/heninger"},
    {"id": "W2134101189", "field": "venue", "value": "USENIX Security Symposium", "was": None,
     "evidence": "USENIX Security 2012 (same page)"},
    {"id": "W87635799", "field": "year", "value": 2011, "was": None,
     "evidence": "USENIX Security 2011: https://www.usenix.org/legacy/events/sec11/tech/full_papers/Checkoway.pdf"},
    {"id": "W87635799", "field": "venue", "value": "USENIX Security Symposium", "was": None,
     "evidence": "USENIX Security 2011 (same paper)"},
    {"id": "W7214398963", "field": "year", "value": 2026, "was": 2027,
     "evidence": "DataCite 10.5281/zenodo.22831586: deposited 2026-09-25; its 'issued' date 2027-03-22 is after the run"},
    {"id": "W2900533666", "field": "doi", "value": "https://doi.org/10.48550/arxiv.1811.07153",
     "was": "https://doi.org/10.21227/249a-3f26",
     "evidence": "DataCite: 10.21227/249a-3f26 is an IEEE DataPort dataset; the record is the arXiv paper its oa_url "
                 "points to (arXiv 1811.07153)"},
    {"id": "W7115892871", "field": "type", "value": "artifact", "was": "conference-paper",
     "evidence": "DataCite 10.5281/zenodo.17964520: resourceTypeGeneral Software"},
]


def clean_title(title: str) -> tuple[str, list[str]]:
    """The title without the pollution in `TITLE_RULES`, and the names of the rules that changed it."""
    fired = []
    for name, pat, rep in TITLE_RULES:
        new = pat.sub(rep, title)
        if new != title:
            fired.append(name)
            title = new
    return title.strip(), fired


def _key(title: str) -> str:
    t = unicodedata.normalize("NFKD", VERSION_MARK.sub("", title)).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", " ", t).strip()


def same_work(a: str, b: str) -> bool:
    """Two titles of one work: equal once normalised, nearly equal (ratio >= 0.95, a word or two apart),
    or one is the other's "(Extended Report)" with the shorter title's words all in it."""
    ka, kb = _key(a), _key(b)
    m = difflib.SequenceMatcher(None, ka, kb)
    if ka == kb or (m.real_quick_ratio() >= 0.95 and m.quick_ratio() >= 0.95 and m.ratio() >= 0.95):
        return True
    marked = [VERSION_MARK.search(a) is not None, VERSION_MARK.search(b) is not None]
    if marked[0] != marked[1]:
        long_, short = (ka, kb) if marked[0] else (kb, ka)
        return set(short.split()) <= set(long_.split())
    return False


def _rank(p: dict) -> tuple:
    """The record kept as the work comes first: a venue, a DOI, not a preprint, more citations, then id."""
    return ("venue" not in p, "doi" not in p, p.get("type") == "preprint", -(p.get("cited_by") or 0), p["id"])


def duplicates(papers: list[dict]) -> dict[str, str]:
    """{duplicate id: id of the record kept as the work}, over papers that are not artifacts."""
    pool = [p for p in papers if p.get("type") != "artifact"]
    groups: list[list[dict]] = []
    for p in pool:
        for g in groups:
            if any(same_work(p["title"], q["title"]) for q in g):
                g.append(p)
                break
        else:
            groups.append([p])
    out = {}
    for g in groups:
        if len(g) > 1:
            keep = min(g, key=_rank)
            out.update({p["id"]: keep["id"] for p in g if p is not keep})
    return out


def review_shortlist(works: dict) -> list[str]:
    """Papers whose OpenAlex primary topic is not a security topic: the ones read by hand for `OFF_TOPIC`."""
    return sorted(i for i, w in works.items() if not SECURITY_TOPIC.search((w.get("topics") or [{}])[0].get("name") or ""))


def read_corrections(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    for r in rows:
        missing = [k for k in ("id", "field", "value", "evidence") if k not in r]
        if missing:
            raise ValueError(f"{path}: correction {r} has no {', '.join(missing)}")
    return rows


def clean(papers: list[dict], works: dict, corrections: list[dict]) -> tuple[list[dict], dict]:
    """Cleaned copies of `papers` (same ids, same order) and how many records each rule changed.

    `works` maps an id to the run's work record (only `venue_type` and `type` are read; may be empty);
    `corrections` are rows of corrections.jsonl."""
    stats: Counter = Counter()
    out = [dict(p) for p in papers]
    dois = {p["doi"].lower(): p["id"] for p in out if p.get("doi")}
    by_id = {p["id"]: p for p in out}
    for p in out:
        title, fired = clean_title(p["title"])
        stats.update(f"title: {f}" for f in fired)
        p["title"] = title
        if (works.get(p["id"]) or {}).get("venue_type") == "repository" and p.get("venue"):
            p["repository"] = p.pop("venue")
            stats["venue: repository moved to `repository`"] += 1
    for c in corrections:
        p = by_id.get(c["id"])
        if p is None:
            raise ValueError(f"correction for {c['id']}, which is not an exported paper")
        if c["field"] == "type" and "openalex_type" not in p:
            p["openalex_type"] = p.get("type")
        p[c["field"]] = c["value"]
        stats[f"{c['field']}: corrected ({c.get('by', 'hand')})"] += 1
    for p in out:
        t = p.get("openalex_type") or p.get("type")
        if p.get("type") != "artifact" and (t in ("software", "dataset") or re.search(r"\bartifact\b", p["title"], re.I)):
            p["openalex_type"], p["type"] = t, "artifact"
            stats["type: artifact"] += 1
        oa = (p.get("oa_url") or "").lower().replace("http://", "https://")
        other = dois.get(oa) if oa.startswith("https://doi.org/") else None
        if other and other != p["id"]:
            m = ARXIV_DOI.search(p.get("doi") or "")
            if m:
                p["oa_url"] = f"https://arxiv.org/pdf/{m.group(1)}"
            else:
                del p["oa_url"]
            stats["oa_url: was another record's DOI"] += 1
    for dup, keep in duplicates(out).items():
        by_id[dup]["duplicate_of"] = keep
        stats["duplicate_of"] += 1
    for pid in OFF_TOPIC:
        if pid in by_id:
            by_id[pid]["off_topic"] = True
            stats["off_topic"] += 1
    stats["missing venue"] = sum("venue" not in p for p in out)
    stats["missing year"] = sum(p.get("year") is None for p in out)
    return out, dict(sorted(stats.items()))


def fetch_venues(papers: list[dict], works: dict, mailto: str | None = None) -> list[dict]:
    """For each repository-hosted paper, the venue OpenAlex lists among the work's own locations (a
    conference, journal or book series), as corrections; one request per 50 works, to api.openalex.org."""
    want = [p["id"] for p in papers if (works.get(p["id"]) or {}).get("venue_type") == "repository"]
    rows = []
    for i in range(0, len(want), 50):
        q = {"filter": "openalex_id:" + "|".join(want[i:i + 50]), "select": "id,locations", "per-page": 50}
        if mailto:
            q["mailto"] = mailto
        with urllib.request.urlopen("https://api.openalex.org/works?" + urllib.parse.urlencode(q), timeout=60) as r:
            for w in json.load(r)["results"]:
                names = sorted({(loc.get("source") or {}).get("display_name") for loc in w.get("locations") or []
                                if (loc.get("source") or {}).get("type") in ("conference", "journal", "book series")})
                if len(names) == 1:
                    rows.append({"id": w["id"].rsplit("/", 1)[-1], "field": "venue", "value": names[0], "was": None,
                                 "by": "openalex-locations",
                                 "evidence": "OpenAlex lists this venue among the work's own locations"})
    return sorted(rows, key=lambda r: r["id"])
