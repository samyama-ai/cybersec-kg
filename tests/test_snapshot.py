import json

import pytest

from etl.schema_doc import collect, render
from etl.snapshot import ALLOWED_DROPS, _counts, _export_problem, _is_empty, write_apoc


def _build(tmp_path):
    nodes = [
        {"labels": ["CVE"], "props": {"id": "CVE-1", "source": "nvd", "epss_score": 0.5}},
        {"labels": ["CWE"], "props": {"id": "CWE-79", "source": "mitre-cwe"}},
        {"labels": ["Technique", "SubTechnique"], "props": {"id": "T1059.001", "source": "mitre-attack"}},
    ]
    edges = [{"src": ["CVE", "CVE-1"], "rel": "HAS_WEAKNESS", "dst": ["CWE", "CWE-79"],
              "props": {"source": "nvd", "ranges": [{"fixed": "1.0"}]}}]
    (tmp_path / "nodes.jsonl").write_text("".join(json.dumps(n) + "\n" for n in nodes))
    (tmp_path / "edges.jsonl").write_text("".join(json.dumps(e) + "\n" for e in edges))
    return tmp_path


def test_apoc_lines_keep_labels_types_and_endpoints(tmp_path):
    b = _build(tmp_path)
    assert write_apoc(b, tmp_path / "out.json") == (3, 1)
    lines = [json.loads(x) for x in (tmp_path / "out.json").read_text().splitlines()]
    assert [x["type"] for x in lines] == ["node", "node", "node", "relationship"]
    assert lines[2]["labels"] == ["Technique", "SubTechnique"]
    assert lines[0]["properties"]["epss_score"] == 0.5
    rel = lines[3]
    assert rel["label"] == "HAS_WEAKNESS"
    assert (rel["start"]["id"], rel["end"]["id"]) == ("0", "1")
    assert rel["end"]["labels"] == ["CWE"]
    assert rel["properties"]["ranges"] == [{"fixed": "1.0"}]


def test_apoc_ids_are_the_same_every_run(tmp_path):
    b = _build(tmp_path)
    write_apoc(b, tmp_path / "a.json")
    write_apoc(b, tmp_path / "b.json")
    assert (tmp_path / "a.json").read_bytes() == (tmp_path / "b.json").read_bytes()


def test_counts_read_the_write_side_of_the_report():
    rep = {"input": {"report": {"nodes": 3, "edges": 1, "dropped": []}},
           "output": {"report": {"nodes": 3, "edges": 1,
                                 "dropped": [{"what": "edge_creation_timestamps", "count": 1}]}}}
    assert _counts(rep) == (3, 1)
    assert _counts({"output": {}}) is None
    assert ALLOWED_DROPS == {"edge_creation_timestamps"}


def test_schema_doc_counts_every_label_and_edge(tmp_path):
    md = render(collect(_build(tmp_path)), "fixture")
    assert "**3 nodes, 1 edges.**" in md
    assert "`Technique` nodes that also carry `SubTechnique`: 1." in md
    assert "| `HAS_WEAKNESS` | 1 | `CVE` -> `CWE` (1) | nvd | `ranges` |" in md


def _apoc_nodes(path):
    lines = [json.loads(x) for x in path.read_text().splitlines()]
    return {x["properties"]["id"]: x["properties"] for x in lines if x["type"] == "node"}


def test_embeddings_are_attached_to_their_nodes_only(tmp_path):
    b = _build(tmp_path)
    (b / "embeddings.jsonl").write_text(json.dumps({"label": "CWE", "id": "CWE-79", "embedding": [0.5, 0.25]}) + "\n\n")
    write_apoc(b, tmp_path / "out.json")
    nodes = _apoc_nodes(tmp_path / "out.json")
    assert nodes["CWE-79"]["embedding"] == [0.5, 0.25]
    assert [i for i, p in nodes.items() if "embedding" in p] == ["CWE-79"]


def test_an_embedding_for_no_node_fails_the_snapshot(tmp_path):
    b = _build(tmp_path)
    (b / "embeddings.jsonl").write_text(json.dumps({"label": "CWE", "id": "CWE-80", "embedding": [0.5]}) + "\n")
    with pytest.raises(SystemExit, match="match no node"):
        write_apoc(b, tmp_path / "out.json")


def test_engine_emptiness_check_fails_closed():
    assert _is_empty({"storage": {"nodes": 0, "edges": 0}}) is True
    assert _is_empty({"storage": {"nodes": 3, "edges": 0}}) is False
    for odd in [{}, {"storage": {}}, {"storage": {"nodes": "0", "edges": 0}}, {"storage": []}, []]:
        assert _is_empty(odd) is None


def test_export_download_is_checked_before_it_replaces_the_snapshot():
    ok = json.dumps([{"what": "edge_creation_timestamps", "count": 3}])
    assert _export_problem(ok, "10", 10) is None
    assert _export_problem("[]", None, 10) is None
    assert "header" in _export_problem(None, "10", 10)
    assert "unreadable" in _export_problem("not json", "10", 10)
    assert "dropped data" in _export_problem(json.dumps([{"what": "embeddings"}]), "10", 10)
    assert "empty" in _export_problem("[]", "0", 0)
    assert "of 10" in _export_problem("[]", "10", 4)


def test_which_text_is_embedded():
    from etl.embed import document_text, query_text
    assert document_text("CVE", {"description": "x"}) is None            # only CVEs in KEV
    assert document_text("CVE", {"in_kev": True, "description": "Log4j RCE"}) == "search_document: Log4j RCE"
    assert document_text("DetectionRule", {"title": "T", "description": "D"}) == "search_document: T. D"
    assert document_text("CWE", {"name": "N"}) == "search_document: N"
    assert document_text("CAPEC", {}) is None
    assert query_text(" sql injection ") == "search_query: sql injection"
    assert document_text("CWE", {"name": "N", "description": ["not", "text"]}) == "search_document: N"


def test_embed_cache_survives_a_partial_line_and_counts_what_it_reuses(tmp_path, monkeypatch):
    from etl import embed
    b = _build(tmp_path)
    (b / "nodes.jsonl").write_text("".join(json.dumps(n) + "\n" for n in [
        {"labels": ["CWE"], "props": {"id": "CWE-1", "name": "same"}},
        {"labels": ["CWE"], "props": {"id": "CWE-2", "name": "same"}},
        {"labels": ["CWE"], "props": {"id": "CWE-3", "name": "other"}}]))
    vec = [0.1] * embed.DIMENSIONS
    cache = tmp_path / "cache"
    cache.mkdir()
    good = json.dumps({"key": embed._key("search_document: same", "d1"), "v": vec})
    (cache / f"{embed.MODEL}.jsonl").write_text(good + "\n" + '{"key": "abc", "v": [0.1, ')   # killed mid-write
    calls, logs = [], []
    monkeypatch.setattr(embed, "model_digest", lambda: "d1")
    monkeypatch.setattr(embed, "embed", lambda texts: calls.append(texts) or [vec for _ in texts])
    meta = embed.run(b, cache, log=logs.append)
    assert calls == [["search_document: other"]]
    assert any("3 texts (2 distinct): 1 distinct cached, 1 to embed" in m for m in logs)
    assert meta["counts"] == {"CWE": 3}
    assert len((b / "embeddings.jsonl").read_text().splitlines()) == 3
    assert embed.load_cache(cache / f"{embed.MODEL}.jsonl")[1] == 0      # the partial line is gone
    assert not list(b.glob("*.tmp"))


def test_schema_vector_indexes_match_the_embedding_model():
    import re
    from pathlib import Path
    from etl.embed import DIMENSIONS
    schema = (Path(__file__).resolve().parents[1] / "schema" / "cybersec_kg.cypher").read_text()
    dims = re.findall(r"CREATE VECTOR INDEX .*dimensions: (\d+)", schema)
    assert dims and set(dims) == {str(DIMENSIONS)}
