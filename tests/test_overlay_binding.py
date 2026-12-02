"""Lockfile values reach the engine as bound parameters; the SBOM tool's size cap and relative paths."""
import json

import pytest

from etl.overlay import CHUNK, fetch_advisories, fetch_cves
from mcp_server import tools
from mcp_server.tools import BadArgument, _lockfile_path, sbom_blast_radius

MARK = "zz-untrusted-name"


class _Recorder:
    """Records every (query, params); answers advisory and CVE lookups for the package and advisory it is given."""

    def __init__(self):
        self.calls = []

    def run(self, query, params=None):
        self.calls.append((query, params))
        if "AFFECTED_BY" in query:
            return [[p, "GHSA-x", "vulnerability", "s", "active", None, None, True]
                    for p in (params or {}).get("ids", []) if MARK in p]
        if "ALIASES" in query:
            return [["GHSA-x", "CVE-2024-1", True, 0.9, "Known"]] if "GHSA-x" in (params or {}).get("ids", []) else []
        raise AssertionError(f"unexpected query {query!r}")


def test_fetches_bind_the_ids_and_chunk_them():
    ids = [f"pkg:npm/{MARK}-{i}" for i in range(CHUNK + 1)] + ["pkg:npm/x'}) DETACH DELETE n //"]
    rec = _Recorder()
    adv = fetch_advisories(rec, ids)
    assert [len(p["ids"]) for _, p in rec.calls] == [CHUNK, 2]
    assert [x for _, p in rec.calls for x in p["ids"]] == ids
    assert all(MARK not in q and "DETACH" not in q and "$ids" in q for q, _ in rec.calls)
    assert len(adv) == CHUNK + 1
    rec.calls.clear()
    assert fetch_cves(rec, ["GHSA-x", "GHSA-'y"])["GHSA-x"][0]["cve"] == "CVE-2024-1"
    assert rec.calls == [(rec.calls[0][0], {"ids": ["GHSA-x", "GHSA-'y"]})] and "GHSA" not in rec.calls[0][0]


def test_sbom_tool_never_puts_a_lockfile_value_in_query_text(tmp_path, monkeypatch):
    lock = {"name": "app", "lockfileVersion": 3, "packages": {
        "": {"dependencies": {MARK: "1"}}, f"node_modules/{MARK}": {"version": "1.0.0"}}}
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))
    monkeypatch.setenv("CYBERSEC_KG_SBOM_ROOT", str(tmp_path))
    rec = _Recorder()
    out = sbom_blast_radius(rec, str(tmp_path / "package-lock.json"))
    assert out["affected_components"] == 1 and out["findings"][0]["cves"] == ["CVE-2024-1"]
    assert rec.calls and all(MARK not in q for q, _ in rec.calls)
    assert any(MARK in x for _, p in rec.calls for x in p["ids"])


def test_sbom_size_cap(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERSEC_KG_SBOM_ROOT", str(tmp_path))
    monkeypatch.setattr(tools, "SBOM_MAX_BYTES", 64)
    f = tmp_path / "uv.lock"
    f.write_bytes(b"#" * 64)
    assert _lockfile_path(str(f)) == f.resolve()          # at the cap: read
    f.write_bytes(b"#" * 65)
    with pytest.raises(BadArgument, match="larger than"):
        _lockfile_path(str(f))


def test_relative_paths_resolve_under_the_sandbox_root_not_the_working_directory(tmp_path, monkeypatch):
    root, elsewhere = tmp_path / "root", tmp_path / "elsewhere"
    (root / "svc").mkdir(parents=True)
    elsewhere.mkdir()
    for d in (root, root / "svc", elsewhere):
        (d / "uv.lock").write_text("version = 1\n")
    monkeypatch.setenv("CYBERSEC_KG_SBOM_ROOT", str(root))
    monkeypatch.chdir(elsewhere)                           # the server runs somewhere else
    assert _lockfile_path("uv.lock") == (root / "uv.lock").resolve()
    assert _lockfile_path("svc/uv.lock") == (root / "svc" / "uv.lock").resolve()
    with pytest.raises(BadArgument):
        _lockfile_path("../elsewhere/uv.lock")             # relative, but out of the root
