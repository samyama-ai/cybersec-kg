import gzip
import json

import pytest

from etl.rdf import iri, literal, term, write


def _build(tmp_path):
    nodes = [{"labels": ["Technique", "SubTechnique"], "props": {"id": "T1059.001", "name": "PowerShell, the shell",
                                                                 "platforms": ["Windows", "Linux"], "is_subtechnique": True}},
             {"labels": ["CVE"], "props": {"id": "CVE-1", "epss_score": 0.5, "description": 'a "quoted"\nline'}},
             {"labels": ["CWE"], "props": {"id": "CWE-79", "embedding": [0.1, 0.2]}}]
    edges = [{"src": ["CVE", "CVE-1"], "rel": "HAS_WEAKNESS", "dst": ["CWE", "CWE-79"], "props": {"source": "nvd"}}]
    (tmp_path / "nodes.jsonl").write_text("".join(json.dumps(n) + "\n" for n in nodes))
    (tmp_path / "edges.jsonl").write_text("".join(json.dumps(e) + "\n" for e in edges))
    return tmp_path


def test_literals_are_typed_and_escaped():
    assert literal(True) == '"true"^^xsd:boolean'
    assert literal(3) == '"3"^^xsd:integer'
    assert literal(0.5) == '"0.5"^^xsd:double'
    assert literal('a "b"\nc') == '"a \\"b\\"\\nc"'
    assert iri("CVE", "CVE-1") == "<https://samyama.ai/kg/cybersec/CVE/CVE-1>"


def test_triple_count_is_exact_even_with_commas_in_text(tmp_path):
    out = tmp_path / "x.ttl.gz"
    s = write(_build(tmp_path), out)
    # T1059.001: 2 types + name + 2 platforms + id + is_subtechnique = 7; CVE-1: 1 + 3 = 4; CWE-79: 1 + id = 2; edge 1
    assert (s["nodes"], s["edges"], s["triples"]) == (3, 1, 14)
    assert s["dropped"] == {"node embeddings": 1, "nested values": 0, "edge properties": 1}
    text = gzip.open(out, "rt").read()
    assert "ck:embedding" not in text and "ck:HAS_WEAKNESS" in text


def test_turtle_parses_when_rdflib_is_available(tmp_path):
    rdflib = pytest.importorskip("rdflib")
    out = tmp_path / "x.ttl.gz"
    s = write(_build(tmp_path), out)
    g = rdflib.Graph()
    g.parse(gzip.open(out, "rt"), format="turtle")
    assert len(g) == s["triples"]


def test_non_finite_doubles_use_xsd_lexical_forms():
    assert literal(float("nan")) == '"NaN"^^xsd:double'
    assert literal(float("inf")) == '"INF"^^xsd:double'
    assert literal(float("-inf")) == '"-INF"^^xsd:double'


def test_names_that_are_not_local_names_become_full_iris():
    assert term("HAS_WEAKNESS") == "ck:HAS_WEAKNESS"
    assert term("x-mitre-version") == "ck:x-mitre-version"
    assert term("a b") == "<https://samyama.ai/ns/cybersec-kg#a%20b>"
    assert term("-lead") == "<https://samyama.ai/ns/cybersec-kg#-lead>"
    assert term("v.1") == "<https://samyama.ai/ns/cybersec-kg#v.1>"


def _odd_build(tmp_path):
    nodes = [{"labels": ["Odd Label"], "props": {"id": "n/1", "weird key": float("nan"), "score": float("-inf"),
                                                 "nested": [{"a": 1}, "flat"], "deep": {"b": 2}}},
             {"labels": ["CWE"], "props": {"id": "CWE-1"}}]
    edges = [{"src": ["Odd Label", "n/1"], "rel": "REL.WITH DOT", "dst": ["CWE", "CWE-1"], "props": {}}]
    (tmp_path / "nodes.jsonl").write_text("\n".join(json.dumps(n) for n in nodes) + "\n\n")
    (tmp_path / "edges.jsonl").write_text("\n" + "".join(json.dumps(e) + "\n" for e in edges) + "  \n")
    return tmp_path


def test_blank_lines_odd_names_non_finite_and_nested_values(tmp_path):
    out = tmp_path / "odd.ttl.gz"
    s = write(_odd_build(tmp_path), out)
    # Odd: type + id + weird key + score + nested's one flat element = 5; CWE-1: type + id = 2; edge 1
    assert (s["nodes"], s["edges"], s["triples"]) == (2, 1, 8)
    assert s["dropped"]["nested values"] == 2          # the dict in `nested`, and `deep`
    assert not (tmp_path / "odd.ttl.gz.tmp").exists()
    rdflib = pytest.importorskip("rdflib")
    g = rdflib.Graph()
    g.parse(gzip.open(out, "rt"), format="turtle")
    assert len(g) == s["triples"]


def test_failed_run_leaves_no_partial_output(tmp_path):
    (tmp_path / "nodes.jsonl").write_text(json.dumps({"labels": [], "props": {"id": "x"}}) + "\n")
    (tmp_path / "edges.jsonl").write_text("")
    out = tmp_path / "bad.ttl.gz"
    with pytest.raises(ValueError, match="line 1: node has no labels"):
        write(tmp_path, out)
    assert not out.exists() and not (tmp_path / "bad.ttl.gz.tmp").exists()
