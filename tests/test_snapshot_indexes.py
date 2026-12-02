"""`etl.snapshot.with_indexes` against a real HTTP server on a free local port (no urllib internals patched):
an export that cannot be published must leave the snapshot as it was."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from etl.snapshot import with_indexes

GOOD = json.dumps([{"what": "edge_creation_timestamps", "count": 3}])


def _engine(nodes_before=0, dropped=GOOD, after=(3, 1), export=b"EXPORTED-SNAPSHOT"):
    """An engine stand-in: status, import, Cypher (counts; schema statements answer empty), export."""
    seen = {"imports": 0, "queries": 0}

    class Engine(BaseHTTPRequestHandler):
        def _send(self, code, body, headers=()):
            self.send_response(code)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            assert self.path == "/api/status"
            self._send(200, json.dumps({"storage": {"nodes": nodes_before, "edges": 0}}).encode())

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if self.path == "/api/snapshot/import":
                seen["imports"] += 1
                self._send(200, b"{}")
            elif self.path == "/api/query":
                seen["queries"] += 1
                q = json.loads(body)["query"]
                recs = [[after[0]]] if "count(n)" in q else [[after[1]]] if "count(e)" in q else []
                self._send(200, json.dumps({"records": recs}).encode())
            elif self.path == "/api/snapshot/export":
                self._send(200, export, [] if dropped is None else [("x-samyama-export-dropped", dropped)])
            else:
                self._send(404, b"")

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Engine)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, seen


def _run(tmp_path, **engine):
    snap = tmp_path / "kg.sgsnap"
    snap.write_bytes(b"ORIGINAL")
    server, seen = _engine(**engine)
    try:
        code = with_indexes(f"http://127.0.0.1:{server.server_port}", snap, 3, 1)
    finally:
        server.shutdown()
        server.server_close()
    assert not list(tmp_path.glob("*.indexed.sgsnap"))     # the download never lingers
    return code, snap.read_bytes(), seen


def test_a_good_export_replaces_the_snapshot(tmp_path):
    code, data, seen = _run(tmp_path)
    assert (code, data) == (0, b"EXPORTED-SNAPSHOT")
    assert seen["imports"] == 1 and seen["queries"] > 2     # the schema was applied, then the counts read


@pytest.mark.parametrize("engine", [
    {"dropped": json.dumps([{"what": "vector_indexes", "count": 5}])},     # the export lost data
    {"dropped": None},                                                     # no loss header: unknown
    {"dropped": "not json"},
    {"export": b""},                                                       # an empty download
])
def test_an_unusable_export_leaves_the_snapshot_alone(tmp_path, engine):
    code, data, _ = _run(tmp_path, **engine)
    assert (code, data) == (1, b"ORIGINAL")


def test_an_engine_that_is_not_empty_is_refused_before_import(tmp_path):
    code, data, seen = _run(tmp_path, nodes_before=5)
    assert (code, data, seen["imports"]) == (1, b"ORIGINAL", 0)


def test_counts_that_differ_after_import_stop_before_export(tmp_path):
    code, data, _ = _run(tmp_path, after=(2, 1))
    assert (code, data) == (1, b"ORIGINAL")
