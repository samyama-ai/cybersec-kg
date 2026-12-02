"""RDF export: carriage returns, repeated list values, and the report written through a temporary file."""
from __future__ import annotations

import gzip
import json

import pytest

import etl.rdf as rdf
from etl.rdf import literal, write


def test_carriage_returns_are_escaped():
    assert literal("a\r\nb") == '"a\\r\\nb"'
    assert literal("only\rcr") == '"only\\rcr"'
    assert "\r" not in literal('x\r"y"\\z')


def _build(tmp_path, nodes, edges=()):
    (tmp_path / "nodes.jsonl").write_text("".join(json.dumps(n) + "\n" for n in nodes))
    (tmp_path / "edges.jsonl").write_text("".join(json.dumps(e) + "\n" for e in edges))
    return tmp_path


def test_carriage_return_survives_a_round_trip(tmp_path):
    rdflib = pytest.importorskip("rdflib")
    text = 'line one\r\nline "two"\rend\\'
    out = tmp_path / "x.ttl.gz"
    s = write(_build(tmp_path, [{"labels": ["CVE"], "props": {"id": "CVE-1", "description": text}}]), out)
    g = rdflib.Graph()
    g.parse(gzip.open(out, "rt", newline=""), format="turtle")
    assert len(g) == s["triples"] == 3
    desc = next(o for p, o in g.predicate_objects() if str(p).endswith("#description"))
    assert str(desc) == text


def test_a_repeated_list_value_is_one_triple(tmp_path):
    nodes = [{"labels": ["Technique", "SubTechnique", "Technique"],
              "props": {"id": "T1", "platforms": ["Linux", "Windows", "Linux"], "scores": [1, 1, 1.0, True, "1"]}}]
    out = tmp_path / "x.ttl.gz"
    s = write(_build(tmp_path, nodes), out)
    # 2 types + id + 2 platforms + 4 scores (1, 1.0, true and "1" are different literals) = 9
    assert s["triples"] == 9
    text = gzip.open(out, "rt").read()
    assert text.count('"Linux"') == 1
    rdflib = pytest.importorskip("rdflib")
    g = rdflib.Graph()
    g.parse(gzip.open(out, "rt"), format="turtle")
    assert len(g) == s["triples"]


def test_report_goes_through_a_temporary_file(tmp_path, monkeypatch):
    build = _build(tmp_path, [{"labels": ["CWE"], "props": {"id": "CWE-1"}}])
    report = tmp_path / "x.report.json"
    report.write_text('{"old": true}\n')
    written = []
    real_replace = rdf.os.replace

    def replace(src, dst):
        written.append((str(src), str(dst)))
        if str(dst) == str(report):
            raise OSError("disk full")              # the rename fails: the old report must still be whole
        return real_replace(src, dst)

    monkeypatch.setattr(rdf.os, "replace", replace)
    with pytest.raises(OSError):
        rdf.main(["--build", str(build), "--out", str(tmp_path / "x.ttl.gz")])
    assert (str(tmp_path / "x.report.json.tmp"), str(report)) in written
    assert json.loads(report.read_text()) == {"old": True}
    assert not (tmp_path / "x.report.json.tmp").exists()
    monkeypatch.setattr(rdf.os, "replace", real_replace)
    assert rdf.main(["--build", str(build), "--out", str(tmp_path / "x.ttl.gz")]) == 0
    assert json.loads(report.read_text())["triples"] == 2
    assert sorted(p.name for p in tmp_path.iterdir() if p.name.startswith("x.")) == ["x.report.json", "x.ttl.gz"]
