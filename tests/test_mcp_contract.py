"""mcp_server/README.md's security contract, held to the code."""
import ast
import inspect
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WRITE = re.compile(r"\b(create|merge|set|delete|remove|drop|detach|load\s+csv)\b", re.I)
QUERY = re.compile(r"\b(MATCH|RETURN|CALL|UNWIND)\b")


def _query_texts(source: str) -> list[str]:
    """Every string literal, f-string parts included, that reads like Cypher."""
    return [n.value for n in ast.walk(ast.parse(source))
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and QUERY.search(n.value)]


def test_the_readme_lists_exactly_the_tools_the_server_exposes():
    served = re.findall(r"@server\.tool\(\)\s+def (\w+)", (ROOT / "mcp_server" / "server.py").read_text())
    listed = re.findall(r"^\| `(\w+)` \|", (ROOT / "mcp_server" / "README.md").read_text(), re.M)
    assert len(served) == 13 and sorted(listed) == sorted(served)


def test_no_tool_query_writes():
    import etl.overlay
    import mcp_server.tools
    sources = [inspect.getsource(mcp_server.tools),
               inspect.getsource(etl.overlay.fetch_advisories), inspect.getsource(etl.overlay.fetch_cves)]
    queries = [q for s in sources for q in _query_texts(s)]
    assert len(queries) > 30                              # the scan does find the queries
    assert [q for q in queries if WRITE.search(q)] == []
    assert "write_overlay" not in inspect.getsource(mcp_server.tools)


def test_a_symlink_out_of_the_sandbox_is_refused_and_one_inside_is_allowed(tmp_path, monkeypatch):
    from mcp_server.tools import BadArgument, _lockfile_path
    root, outside = tmp_path / "root", tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "uv.lock").write_text("version = 1\n")
    (root / "real").mkdir()
    (root / "real" / "uv.lock").write_text("version = 1\n")
    (root / "uv.lock").symlink_to(outside / "uv.lock")
    (root / "linked").mkdir()
    (root / "linked" / "uv.lock").symlink_to(root / "real" / "uv.lock")
    monkeypatch.setenv("CYBERSEC_KG_SBOM_ROOT", str(root))
    with pytest.raises(BadArgument):
        _lockfile_path(str(root / "uv.lock"))
    assert _lockfile_path(str(root / "linked" / "uv.lock")) == (root / "real" / "uv.lock").resolve()
