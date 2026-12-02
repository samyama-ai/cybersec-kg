import json
from pathlib import Path

import pytest

from benchmarks.catalog import catalog_file, questions, vectors


def test_committed_query_vectors_are_current_for_every_vector_entry():
    assert set(vectors.stored_vectors()) == set(vectors.VECTOR_TEXTS)
    assert not [e["id"] for e in questions.resolved() if vectors.MISSING_VECTOR in e["cypher"]]
    assert not [e["id"] for e in questions.resolved() if vectors.VECTOR_SLOT.search(e["cypher"])]


def test_vectors_are_read_when_the_entries_are_resolved_not_at_import(tmp_path, monkeypatch):
    f = tmp_path / "v.json"
    f.write_text(json.dumps({"model": "nomic-embed-text", "prefix": "search_query: ",
                             "texts": dict(vectors.VECTOR_TEXTS), "vectors": {k: [0.25] for k in vectors.VECTOR_TEXTS}}))
    monkeypatch.setattr(vectors, "VECTOR_FILE", f)
    vs01 = next(e for e in questions.resolved() if e["id"] == "vs01")
    assert "cosine(n.embedding, [0.250000])" in vs01["cypher"]
    assert "<query vector vs01>" in next(e for e in questions.ENTRIES if e["id"] == "vs01")["cypher"]


def test_a_vector_written_for_other_text_or_model_is_stale(tmp_path):
    f = tmp_path / "v.json"
    base = {"model": "nomic-embed-text", "prefix": "search_query: ", "texts": dict(vectors.VECTOR_TEXTS),
            "vectors": {k: [0.0] for k in vectors.VECTOR_TEXTS}}
    f.write_text(json.dumps({**base, "texts": {**base["texts"], "vs01": "something else"}}))
    assert "vs01" not in vectors.stored_vectors(f) and "vs02" in vectors.stored_vectors(f)
    f.write_text(json.dumps({**base, "model": "another-model"}))
    assert vectors.stored_vectors(f) == {}


def test_write_refuses_to_emit_a_placeholder(tmp_path, monkeypatch):
    entry = {"id": "vs99", "cypher": f"RETURN {vectors.MISSING_VECTOR}", "unanswerable": False}
    monkeypatch.setattr(questions, "ENTRIES", [*questions.ENTRIES, entry])
    with pytest.raises(SystemExit, match="vs99"):
        questions.main(["--write", str(tmp_path / "q.json")])
    assert not (tmp_path / "q.json").exists()


def test_a_vector_from_another_build_of_the_model_is_stale_when_the_digest_is_checked(tmp_path):
    f = tmp_path / "v.json"
    f.write_text(json.dumps({"model": "nomic-embed-text", "digest": "aaa", "prefix": "search_query: ",
                             "texts": dict(vectors.VECTOR_TEXTS), "vectors": {k: [0.0] for k in vectors.VECTOR_TEXTS}}))
    assert set(vectors.stored_vectors(f)) == set(vectors.VECTOR_TEXTS)    # reading needs no Ollama
    assert set(vectors.stored_vectors(f, "aaa")) == set(vectors.VECTOR_TEXTS)
    assert vectors.stored_vectors(f, "bbb") == {}


def _fake_ollama(monkeypatch, tmp_path, digests):
    import etl.embed
    import mcp_server.tools
    f = tmp_path / "query_vectors.json"
    f.write_text(json.dumps({"model": "nomic-embed-text", "digest": "old", "prefix": "search_query: ",
                             "texts": dict(vectors.VECTOR_TEXTS), "vectors": {k: [0.0] for k in vectors.VECTOR_TEXTS}}))
    monkeypatch.setattr(vectors, "VECTOR_FILE", f)
    monkeypatch.setattr(etl.embed, "model_digest", lambda: next(digests))
    monkeypatch.setattr(mcp_server.tools, "embed_query", lambda t: [0.5])
    return f


def test_embed_notes_a_new_model_build_and_records_its_digest(tmp_path, monkeypatch, capsys):
    f = _fake_ollama(monkeypatch, tmp_path, iter(["new", "new"]))
    assert questions.main(["--embed"]) == 0
    assert "re-bless" in capsys.readouterr().err
    d = json.loads(f.read_text(encoding="utf-8"))
    assert d["digest"] == "new" and d["vectors"]["vs01"] == [0.5]


def test_embed_refuses_a_model_that_changed_mid_run(tmp_path, monkeypatch):
    f = _fake_ollama(monkeypatch, tmp_path, iter(["new", "newer"]))
    before = f.read_text()
    with pytest.raises(SystemExit, match="changed while embedding"):
        questions.main(["--embed"])
    assert f.read_text() == before


def test_check_reports_http_errors_and_unreachable_engines(monkeypatch):
    import io
    import urllib.error
    import urllib.request
    entry = {"cypher": "RETURN 1", "params": []}

    def refuse(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, io.BytesIO(b"bad query \xff"))
    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    rows, _, note = catalog_file.run("http://engine", entry)
    assert rows == -1 and note.startswith("HTTP 400: bad query")

    def down(req, timeout):
        raise urllib.error.URLError("connection refused")
    monkeypatch.setattr(urllib.request, "urlopen", down)
    rows, _, note = catalog_file.run("http://engine", entry)
    assert rows == -1 and note.startswith("URLError")


def test_catalog_files_have_one_entry_per_line(tmp_path):
    here = Path(questions.__file__).parent
    for name in ("questions.json", "cybersec.queries.json"):
        text = (here / name).read_text(encoding="utf-8")
        doc = json.loads(text)
        entries = doc if isinstance(doc, list) else doc["entries"]
        assert text == catalog_file.dumps(doc), f"{name} is not in the one-entry-per-line layout"
        assert len(text.splitlines()) <= len(entries) + 12 <= 500
    assert [e["id"] for e in json.loads((here / "questions.json").read_text())] == [e["id"] for e in questions.ENTRIES]


def test_layout_writes_one_entry_per_line_and_keeps_every_value(tmp_path):
    doc = {"format": "samyama.queries/1", "publishable": True,
           "entries": [{"id": "a", "cypher": "RETURN 'x\\ny'", "params": [{"name": "p", "sample": "é"}]}, {"id": "b"}]}
    f = tmp_path / "c.json"
    f.write_text(json.dumps(doc, indent=2))
    assert catalog_file.relayout(f) == 2
    lines = f.read_text(encoding="utf-8").splitlines()
    assert json.loads(f.read_text(encoding="utf-8")) == doc and len(lines) == 8
    assert lines[3] == '  "entries": [' and json.loads(lines[4].rstrip(",")) == doc["entries"][0]
    lst = tmp_path / "q.json"
    catalog_file.write(lst, doc["entries"])
    assert lst.read_text().splitlines()[0] == "[" and json.loads(lst.read_text()) == doc["entries"]
    empty = tmp_path / "e.json"
    catalog_file.write(empty, {"format": "x", "entries": []})
    assert json.loads(empty.read_text()) == {"format": "x", "entries": []}
