"""The embedding answer is checked, and a snapshot refuses vectors that no longer match their text."""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from etl import embed
from etl.snapshot import write_apoc


def _ollama(answer):
    """A real HTTP server on a free local port that answers /api/embed with `answer(texts)` as the vectors."""
    class Ollama(BaseHTTPRequestHandler):
        def do_POST(self):
            texts = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["input"]
            body = json.dumps({"embeddings": answer(texts)}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Ollama)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.mark.parametrize("answer, error", [
    (lambda ts: [[0.1] * embed.DIMENSIONS for _ in ts[1:]], "asked for 2 vectors, got 1"),
    (lambda ts: [[0.1] * embed.DIMENSIONS for _ in ts] + [[0.1] * embed.DIMENSIONS], "asked for 2 vectors, got 3"),
    (lambda ts: [[0.1] * embed.DIMENSIONS, [0.1] * 384], "dimensions"),
    (lambda ts: None, None),
])
def test_embed_checks_the_vector_count_and_dimensions(monkeypatch, answer, error):
    server = _ollama(answer if error else lambda ts: [[0.1] * embed.DIMENSIONS for _ in ts])
    monkeypatch.setenv("OLLAMA_URL", f"http://127.0.0.1:{server.server_port}")
    try:
        if error:
            with pytest.raises(RuntimeError, match=error):
                embed.embed(["a", "b"], tries=1)
        else:
            assert [len(v) for v in embed.embed(["a", "b"], tries=1)] == [embed.DIMENSIONS] * 2
    finally:
        server.shutdown()
        server.server_close()


def _nodes(b, nodes):
    (b / "nodes.jsonl").write_text("".join(json.dumps({"labels": [lab], "props": p}) + "\n" for lab, p in nodes))


NODES = [("CWE", {"id": "CWE-79", "name": "XSS"}), ("CVE", {"id": "CVE-1", "in_kev": True, "description": "RCE"}),
         ("CVE", {"id": "CVE-2", "description": "not in KEV"}), ("Vendor", {"id": "v", "name": "not embedded"})]


@pytest.fixture
def build(tmp_path, monkeypatch):
    b = tmp_path / "build"
    b.mkdir()
    _nodes(b, NODES)
    (b / "edges.jsonl").write_text("")
    vec = [0.1] * embed.DIMENSIONS
    monkeypatch.setattr(embed, "model_digest", lambda: "d1")
    monkeypatch.setattr(embed, "embed", lambda texts: [vec for _ in texts])
    meta = embed.run(b, tmp_path / "cache", log=lambda m: None)
    assert meta["text_sha256"] == {"CVE": {"CVE-1": embed.text_hash("search_document: RCE")},
                                   "CWE": {"CWE-79": embed.text_hash("search_document: XSS")}}
    return b


def test_fresh_embeddings_pass(build, tmp_path):
    logs = []
    assert write_apoc(build, tmp_path / "out.json", log=logs.append) == (4, 0)
    assert logs == ["embeddings: 2 attached"]


@pytest.mark.parametrize("change, kind", [
    (lambda n: n.__setitem__(0, ("CWE", {"id": "CWE-79", "name": "Cross-site scripting"})), "1 vector(s) made from"),
    (lambda n: n.__setitem__(2, ("CVE", {"id": "CVE-2", "in_kev": True, "description": "new in KEV"})),
     "1 node(s) with text but no vector"),
    (lambda n: n.__setitem__(1, ("CVE", {"id": "CVE-1", "description": "RCE"})), "1 vector(s) made from"),  # left KEV
])
def test_a_rebuild_without_re_embedding_fails_the_snapshot(build, tmp_path, change, kind):
    nodes = list(NODES)
    change(nodes)
    _nodes(build, nodes)                                    # rebuilt; etl.embed not run again
    with pytest.raises(SystemExit, match=re.escape(kind)):
        write_apoc(build, tmp_path / "out.json")
    logs = []
    write_apoc(build, tmp_path / "out.json", log=logs.append, allow_stale=True)
    assert any(m.startswith("WARNING: embeddings are stale") and kind in m for m in logs)


def test_old_meta_without_hashes_still_works_with_a_warning(build, tmp_path):
    meta = json.loads((build / "embeddings.meta.json").read_text())
    del meta["text_sha256"]
    (build / "embeddings.meta.json").write_text(json.dumps(meta))
    _nodes(build, [("CWE", {"id": "CWE-79", "name": "changed"})] + NODES[1:])
    logs = []
    assert write_apoc(build, tmp_path / "out.json", log=logs.append) == (4, 0)
    assert any("no text hashes" in m for m in logs) and "embeddings: 2 attached" in logs
