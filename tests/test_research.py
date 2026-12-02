import json

import pytest

from etl.model import Graph
from etl.sources.research import evidence, export, load_research
from mcp_server.research_tool import research_papers
from mcp_server.tools import BadArgument


def _run(tmp_path):
    run = tmp_path / "run"
    (run / "graph").mkdir(parents=True)
    (run / "links").mkdir()
    nodes = [{"id": "W1", "label": "Paper", "title": "Log4Shell in the wild", "year": 2022, "cited_by": 9,
              "abstract": "kept out", "keywords": ["kept out"], "seed_of": ["someone"], "source": "openalex"},
             {"id": "W2", "label": "Paper", "title": "Unlinked", "source": "openalex"},
             {"id": "method:x", "label": "Method", "name": "kept out", "source": "extraction"}]
    (run / "graph" / "nodes.jsonl").write_text("".join(json.dumps(n) + "\n" for n in nodes))
    links = [{"paper": "W1", "rel": "MENTIONS_CWE", "label": "CWE", "target": "CWE-502", "field": "abstract",
              "matched": "deserialization of untrusted data", "match": "name"},
             {"paper": "W1", "rel": "MENTIONS_CWE", "label": "CWE", "target": "CWE-502", "field": "extract.subjects",
              "matched": "unsafe deserialization", "match": "name"},
             {"paper": "W1", "rel": "MENTIONS_TECHNIQUE", "label": "Technique", "target": "T1190",
              "field": "extract.methods", "matched": "exploit public-facing application", "match": "name"}]
    (run / "links" / "links.jsonl").write_text("".join(json.dumps(link) + "\n" for link in links))
    return run


def test_export_keeps_only_linked_papers_and_no_model_text(tmp_path):
    out = tmp_path / "data"
    stats = export(_run(tmp_path), out, {"run": "t"})
    assert stats["papers"] == 1 and stats["links"] == 3
    assert stats["by_evidence"] == {"paper-text": 1, "llm-extract": 2}
    paper = json.loads((out / "papers.jsonl").read_text())
    assert paper == {"id": "W1", "title": "Log4Shell in the wild", "year": 2022, "cited_by": 9}
    # one file per relationship, none for a relationship without links, no single links.jsonl
    assert sorted(f.name for f in out.glob("links*.jsonl")) == ["links-cwe.jsonl", "links-technique.jsonl"]
    assert len((out / "links-cwe.jsonl").read_text().splitlines()) == 2


def test_load_marks_evidence_per_link(tmp_path):
    out = tmp_path / "data"
    export(_run(tmp_path), out, {"run": "t", "linker_commit": "abc"})
    g = Graph()
    s = load_research(g, out)
    assert s["papers"] == 1 and s["links"] == 2 and s["linker_commit"] == "abc"
    assert g.nodes[("Paper", "W1")]["source"] == "openalex"
    cwe = g.edges[("Paper", "W1", "MENTIONS_CWE", "CWE", "CWE-502")]
    # found both in the abstract and in a model's extract: the abstract is enough
    assert cwe["evidence"] == "paper-text" and cwe["fields"] == ["abstract", "extract.subjects"]
    assert g.edges[("Paper", "W1", "MENTIONS_TECHNIQUE", "Technique", "T1190")]["evidence"] == "llm-extract"
    assert evidence("title") == "paper-text" and evidence("extract.problems") == "llm-extract"


class FakeClient:
    """Answers the existence check and one route; records the parameters sent."""

    def __init__(self):
        self.calls = []

    def run(self, query, params=None):
        self.calls.append((query, params))
        if query.startswith("MATCH (n:"):
            return {"columns": ["n.id"], "records": [["CVE-2021-44228"]]}
        if "HAS_WEAKNESS]->(x:CWE)" in query:
            return {"columns": [], "records": [["W1", "A", 2022, None, 5, None, None, "CWE-502", ["m"], "paper-text"],
                                               ["W2", "B", 2021, None, 50, None, None, "CWE-20", ["n"],
                                                "llm-extract"]]}
        if "EXPLOITED_BY" in query:   # W1 again, by a less direct route: reported once, under the first route
            return {"columns": [],
                    "records": [["W1", "A", 2022, None, 5, None, None, "CAPEC-586", ["o"], "paper-text"]]}
        return {"columns": [], "records": []}


def test_research_papers_orders_by_route_and_dedupes(monkeypatch):
    import mcp_server.research_tool as R
    monkeypatch.setattr(R, "_rows", lambda c, q, p=None, cols=None: c.run(q, p)["records"])
    c = FakeClient()
    r = research_papers(c, "cve-2021-44228")
    assert r["label"] == "CVE" and r["papers_total"] == 2
    assert [p["paper"] for p in r["papers"]] == ["W2", "W1"]   # same route: most cited first
    assert all(p["route"] == "its weakness" for p in r["papers"])
    assert all(params["evidence"] == ["paper-text", "llm-extract"] for q, params in c.calls[1:])
    research_papers(c, "T1190", paper_text_only=True)
    assert c.calls[-1][1]["evidence"] == ["paper-text"]
    with pytest.raises(BadArgument):
        research_papers(c, "CVE-2021-44228' OR 1=1")


def test_research_papers_refuses_non_string_ids_and_bad_limits(monkeypatch):
    for bad in [None, 42, ["CWE-79"]]:
        with pytest.raises(BadArgument):
            research_papers(None, bad)
    monkeypatch.setattr("mcp_server.research_tool._rows", lambda *a, **k: [["CWE-79"]])
    with pytest.raises(BadArgument):
        research_papers(None, "CWE-79", limit="lots")


def test_tools_module_still_exposes_research_papers():
    import mcp_server.tools as T
    from mcp_server import research_tool
    assert T.research_papers is research_tool.research_papers
    assert T.RESEARCH_ROUTES is research_tool.RESEARCH_ROUTES
    with pytest.raises(AttributeError):
        T.no_such_tool


def test_jsonl_skips_blank_lines_and_names_a_bad_line(tmp_path):
    run = _run(tmp_path)
    f = run / "links" / "links.jsonl"
    f.write_text(f.read_text() + "\n   \n")
    assert export(run, tmp_path / "a", {})["links"] == 3   # trailing blank lines are fine
    f.write_text(f.read_text() + "{not json\n")
    with pytest.raises(ValueError, match=r"links.jsonl:\d+: not JSON"):
        export(run, tmp_path / "b", {})


def test_unknown_rel_missing_field_and_orphan_links(tmp_path):
    run = _run(tmp_path)
    f = run / "links" / "links.jsonl"
    good = f.read_text()
    f.write_text(good + json.dumps({"paper": "W1", "rel": "MENTIONS_X", "target": "X", "field": "title",
                                    "matched": "x", "match": "id"}) + "\n")
    with pytest.raises(ValueError, match="unknown relationship 'MENTIONS_X'"):
        export(run, tmp_path / "a", {})
    f.write_text(good + json.dumps({"paper": "W1", "rel": "MENTIONS_CWE"}) + "\n")
    with pytest.raises(ValueError, match="link has no target, field, matched, match"):
        export(run, tmp_path / "b", {})
    f.write_text(good + json.dumps({"paper": "W9", "rel": "MENTIONS_CWE", "target": "CWE-79", "field": "title",
                                    "matched": "xss", "match": "name"}) + "\n")   # W9 is not in the run's graph
    stats = export(run, tmp_path / "c", {})
    assert stats["links"] == 3 and stats["links_without_paper"] == 1
    assert "W9" not in (tmp_path / "c" / "links-cwe.jsonl").read_text()


def test_skip_research_flag(monkeypatch):
    from etl.build import skip_research
    for value, skip in [("", False), ("0", False), ("false", False), (" No ", False), ("1", True), ("yes", True)]:
        monkeypatch.setenv("CYBERSEC_SKIP_RESEARCH", value)
        assert skip_research() is skip, value
    monkeypatch.delenv("CYBERSEC_SKIP_RESEARCH")
    assert skip_research() is False


def test_research_routes_are_distinct_and_counted_per_route(monkeypatch):
    import mcp_server.research_tool as R
    assert all("RETURN DISTINCT" in q and f"LIMIT {R.ROUTE_CAP}" in q for rs in R.RESEARCH_ROUTES.values()
               for _, q in rs)
    monkeypatch.setattr(R, "_rows", lambda c, q, p=None, cols=None: c.run(q, p)["records"])

    class Dupes(FakeClient):
        def run(self, query, params=None):
            r = super().run(query, params)
            if "HAS_WEAKNESS]->(x:CWE)" in query:   # the same link twice, as two paths would give it
                r = {"columns": [], "records": r["records"] + r["records"][:1]}
            return r

    r = research_papers(Dupes(), "CVE-2021-44228")
    by = {x["route"]: x for x in r["routes"]}
    assert by["its weakness"] == {"route": "its weakness", "links": 2, "papers": 2, "new_papers": 2,
                                  "truncated": False}
    # W1 again: a link on this route, but not a new paper
    assert by["an attack pattern on its weakness"]["links"] == 1
    assert by["an attack pattern on its weakness"]["new_papers"] == 0
    w1 = next(p for p in r["papers"] if p["paper"] == "W1")
    assert len(w1["mentions"]) == 1


def test_research_papers_flags_and_limits_are_checked_before_the_lookup(monkeypatch):
    import mcp_server.research_tool as R
    for bad in ["lots", 2.5, True, None]:
        with pytest.raises(BadArgument, match="limit"):
            research_papers(None, "CWE-79", limit=bad)      # no client: refused before any query
    for bad in ["maybe", 2, None, [True]]:
        with pytest.raises(BadArgument, match="paper_text_only"):
            research_papers(None, "CWE-79", paper_text_only=bad)
    monkeypatch.setattr(R, "_rows", lambda c, q, p=None, cols=None: c.run(q, p)["records"])
    c = FakeClient()
    for flag, evidence in [("false", ["paper-text", "llm-extract"]), ("True", ["paper-text"]), (0, None), (1, None)]:
        r = research_papers(c, "CVE-2021-44228", paper_text_only=flag, limit="3")
        assert isinstance(r["paper_text_only"], bool)
        if evidence:
            assert c.calls[-1][1]["evidence"] == evidence


def test_research_tool_can_be_imported_before_tools():
    import subprocess
    from pathlib import Path
    import sys
    code = "import mcp_server.research_tool as R, mcp_server.tools as T; assert T.research_papers is R.research_papers"
    subprocess.run([sys.executable, "-c", code], check=True, cwd=Path(__file__).resolve().parents[1])


def test_add_research_warns_when_it_leaves_the_layer_out(tmp_path, monkeypatch, capsys):
    from etl.build import add_research
    monkeypatch.delenv("CYBERSEC_SKIP_RESEARCH", raising=False)
    g, meta = Graph(), {}
    add_research(g, meta, tmp_path / "nowhere")
    assert meta == {} and "research layer left out" in capsys.readouterr().err
    out = tmp_path / "research"
    export(_run(tmp_path), out, {})
    monkeypatch.setenv("CYBERSEC_SKIP_RESEARCH", "1")
    add_research(g, meta, out)
    assert meta == {} and "CYBERSEC_SKIP_RESEARCH" in capsys.readouterr().err
    monkeypatch.setenv("CYBERSEC_SKIP_RESEARCH", "0")
    add_research(g, meta, out)
    assert meta["research-kit-linker"]["papers"] == 1 and capsys.readouterr().err == ""


def test_load_reads_an_older_single_links_file(tmp_path):
    out = tmp_path / "data"
    export(_run(tmp_path), out, {"run": "t"})
    rows = (out / "links-cwe.jsonl").read_text() + (out / "links-technique.jsonl").read_text()
    for f in out.glob("links-*.jsonl"):
        f.unlink()
    (out / "links.jsonl").write_text(rows)
    g = Graph()
    assert load_research(g, out)["links"] == 2
    export(_run(tmp_path / "again"), out, {"run": "t"})     # a new export replaces the old single file
    assert not (out / "links.jsonl").exists()
