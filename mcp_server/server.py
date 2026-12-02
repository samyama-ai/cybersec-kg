"""MCP server exposing cybersec-kg.

    pip install -e ".[mcp]"
    python -m mcp_server.server                 # stdio; CYBERSEC_KG_URL picks the engine

The tools are in mcp_server/tools.py, where each one is documented. They are
shaped around the questions a security team asks, take validated arguments,
bind them as query parameters, and say so when a CVE, package, weakness,
technique, control or asset is not in the graph.

A refused argument comes back as an MCP error result (`isError`) with a plain
message, as does an engine that answers with an error (its HTTP status and
message) and an engine or embedding service that cannot be reached; each is
also logged. Any other failure is the SDK's generic error, with the details in
the server's log. Arguments are checked by type: a bool flag takes true/false
(or the strings "true"/"false"), a number takes a number or its digits, and
anything else is refused rather than coerced.

`sbom_blast_radius` reads only lockfiles and SBOMs, at most 20 MB, and only
under one directory tree: CYBERSEC_KG_SBOM_ROOT when it is set, otherwise the
directory the server was started in. Numbers have ranges: `limit` above 100
and `k` above 25 are clamped to that cap, but anything below 1 or above 10,000
is refused, as is `budget_hours` outside 1-20000 and `min_epss` outside 0-1.

`mcp.server.mcpserver.MCPServer` is the SDK 2.x API (checked against mcp
2.3.0, which runs a sync tool on a worker thread, so a slow query does not
block the event loop), hence `mcp>=2.3,<3` in pyproject.toml. Without the
`mcp` extra the module still imports (the tools are plain functions), and
`main()`, the `cybersec-kg-mcp` script, stops with a message saying what to
install.
"""
from __future__ import annotations

import logging
import threading
import urllib.error

from etl.loader import EngineError

from . import tools

try:
    from mcp.server.mcpserver import MCPServer
    from mcp.server.mcpserver.exceptions import ToolError
    MISSING_SDK = None
except ImportError as e:                         # the `mcp` extra is not installed
    MISSING_SDK = e

    class ToolError(Exception):
        pass

    class MCPServer:
        """Stands in for the SDK so the module imports; `main()` refuses to start."""

        def __init__(self, *a, **kw):
            pass

        def tool(self, *a, **kw):
            return lambda fn: fn

log = logging.getLogger("cybersec-kg-mcp")

server = MCPServer(
    "cybersec-kg",
    instructions=(
        "A knowledge graph of public security registries (NVD, CISA KEV, FIRST EPSS, OSV, CWE, CAPEC, "
        "ATT&CK, D3FEND, SigmaHQ, NIST SP 800-53) and a synthetic enterprise. When a tool answers "
        "found=false, the thing asked about is not in the graph: say so instead of guessing."),
)
_client = None
_client_lock = threading.Lock()


def client():
    global _client
    with _client_lock:
        if _client is None:
            _client = tools.default_client()
        return _client


def _safe(fn, *args, **kwargs) -> dict:
    """Run a tool; the failures a caller can act on become an MCP error result with a plain message."""
    name = getattr(fn, "__name__", "tool")
    try:
        return fn(client(), *args, **kwargs)
    except tools.BadArgument as e:
        log.info("%s: bad argument: %s", name, e)
        raise ToolError(f"bad argument: {e}") from e
    except tools.SolverInputError as e:          # the graph's data is more than the exact solvers take
        log.warning("%s: solver refused: %s", name, e)
        raise ToolError(f"cannot answer exactly: {e}") from e
    except EngineError as e:                     # the engine answered, with an error
        log.warning("%s: engine error: %s", name, e)
        raise ToolError(f"the graph engine (CYBERSEC_KG_URL) answered with an error"
                        f"{f' (HTTP {e.status})' if e.status else ''}: {e.message[:200]}") from e
    except urllib.error.HTTPError as e:          # before URLError, its base class: Ollama answered
        log.warning("%s: embedding service HTTP %s", name, e.code)
        raise ToolError(f"the embedding service (OLLAMA_URL) answered HTTP {e.code}; is the model pulled?") from e
    except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
        log.warning("%s: unreachable: %s", name, e)
        raise ToolError("the graph engine (CYBERSEC_KG_URL) or, for semantic_search, the embedding service "
                        "(OLLAMA_URL) could not be reached") from e


@server.tool()
def cve_lookup(cve_id: str) -> dict:
    """Everything the graph knows about one CVE: CVSS, EPSS, KEV status, weaknesses, OSV advisories,
    number of affected products and Sigma rules that detect it."""
    return _safe(tools.cve_lookup, cve_id)


@server.tool()
def package_advisories(purl: str, version: str | None = None) -> dict:
    """Advisories on an open-source package (purl without version, e.g. pkg:pypi/pillow). With `version`,
    only the advisories whose ranges include that exact version."""
    return _safe(tools.package_advisories, purl, version)


@server.tool()
def sbom_blast_radius(path: str) -> dict:
    """Match a lockfile or SBOM on this machine (package-lock.json, Cargo.lock, uv.lock, CycloneDX, SPDX)
    against every advisory: malicious packages first, then KEV, then EPSS, with the dependency path. Read-only;
    only lockfile and SBOM names, at most 20 MB, and only under CYBERSEC_KG_SBOM_ROOT (default: the
    server's working directory)."""
    return _safe(tools.sbom_blast_radius, path)


@server.tool()
def kev_epss_triage(min_epss: float = 0.5, kev_only: bool = False, limit: int = 20) -> dict:
    """The CVEs most worth fixing first: actively exploited (KEV) first, then by EPSS, then CVSS."""
    return _safe(tools.kev_epss_triage, min_epss, kev_only, limit)


@server.tool()
def cwe_subtree_exposure(cwe_id: str) -> dict:
    """A CWE weakness and everything more specific under it: how many CVEs and exploited CVEs fall there."""
    return _safe(tools.cwe_subtree_exposure, cwe_id)


@server.tool()
def technique_coverage(technique_id: str) -> dict:
    """For an ATT&CK technique: the groups that use it, and the D3FEND defences, Sigma rules, mitigations
    and NIST controls against it (through D3FEND, and CTID's direct mappings)."""
    return _safe(tools.technique_coverage, technique_id)


@server.tool()
def d3fend_sigma_coverage_gap(tactic: str | None = None, limit: int = 25) -> dict:
    """Live Enterprise ATT&CK techniques with neither a D3FEND defence nor a Sigma rule, most used by
    threat groups first; optionally for one tactic (e.g. 'Credential Access')."""
    return _safe(tools.d3fend_sigma_coverage_gap, tactic, limit)


@server.tool()
def nist_control_impact(control_id: str) -> dict:
    """What a NIST SP 800-53 control (e.g. ac-2) reaches: the D3FEND defences that implement it and how many
    ATT&CK techniques they counter; and, separately, the techniques CTID maps the control to directly."""
    return _safe(tools.nist_control_impact, control_id)


@server.tool()
def attack_paths_to_crown_jewels(asset_id: str | None = None) -> dict:
    """Shortest routes from the internet to each crown-jewel asset of the synthetic enterprise, or to one asset."""
    return _safe(tools.attack_paths_to_crown_jewels, asset_id)


@server.tool()
def min_cut_to_crown_jewel(asset_id: str) -> dict:
    """The fewest network flows that, closed, leave no route from the internet to this asset (exact min cut)."""
    return _safe(tools.min_cut_to_crown_jewel, asset_id)


@server.tool()
def pareto_remediation_plan(budget_hours: int, kev_only: bool = False) -> dict:
    """The upgrades that remove the most exploitation risk within a budget of engineering hours (exact),
    with the cost/risk frontier and what ranking by CVSS alone would have achieved."""
    return _safe(tools.pareto_remediation_plan, budget_hours, kev_only)


@server.tool()
def semantic_search(text: str, label: str = "Technique", k: int = 10) -> dict:
    """Registry entries closest in meaning to `text`. label: CWE, CAPEC, Technique, DetectionRule or CVE
    (exploited CVEs only)."""
    return _safe(tools.semantic_search, text, label, k)


@server.tool()
def research_papers(entry_id: str, paper_text_only: bool = False, limit: int = 25) -> dict:
    """Research papers about a CVE, CWE, CAPEC attack pattern or ATT&CK technique, most direct route first
    (the paper names it, or names its weakness, technique or attack pattern). paper_text_only leaves out
    links found only in a language model's extract of the paper."""
    return _safe(tools.research_papers, entry_id, paper_text_only, limit)


def main() -> None:
    if MISSING_SDK is not None:
        raise SystemExit(f"cybersec-kg-mcp needs the MCP SDK, which is not installed ({MISSING_SDK}): "
                         "pip install 'cybersec-kg[mcp]' (or pip install -e \".[mcp]\" in a checkout)")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    server.run()


if __name__ == "__main__":
    main()
