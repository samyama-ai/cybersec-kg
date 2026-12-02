"""The thirteen cybersec-kg tools, as plain functions over a running engine.

`mcp_server.server` exposes them over MCP; tests call them directly. The
thirteenth, `research_papers`, lives in `mcp_server.research_tool` and is
reachable here too.

Every tool:
- checks its arguments against a strict pattern before anything reaches
  the engine, and passes them as bound parameters (`$name`), never pasted
  into the query text;
- says plainly when the thing asked about is not in the graph
  (`{"found": false, "message": ...}`), so a model reads "no such CVE",
  not an empty list it might fill with a guess;
- is deterministic: the same graph gives the same answer.

The two remediation tools compute exactly, outside the engine:
`min_cut_to_crown_jewel` is a max-flow / min-cut over the twin's network
flows, and `pareto_remediation_plan` is a 0/1 knapsack, exact here because
each upgrade fixes exactly one installed component, so the risk it removes
adds up (checked: the tool answers `exact: false` when it does not hold).
(`algo.or.solve` is heuristic and writes to the graph; see docs/engine-notes.md.)
"""
from __future__ import annotations

import json
import os
import re
import urllib.request
from collections import defaultdict, deque
from pathlib import Path

from etl.loader import Client
# re-exported: callers and tests import the solvers and the argument checks from here
from mcp_server.args import (ASSET, CONTROL, CVE, CWE, PURL, TECHNIQUE, VERSION, BadArgument,  # noqa: F401
                             as_flag, as_float, as_int, check)
from mcp_server.solvers import (MAX_BUDGET, SolverInputError, by_risk_per_hour, greedy, knapsack,  # noqa: F401
                                min_cut)

# One fixed query per searchable label: nothing is assembled at call time.
VECTOR_QUERIES = {
    label: f"CALL db.index.vector.queryNodes('{label}', 'embedding', $v, 25) YIELD node AS r, score "
           f"RETURN r.id, {shown}, score ORDER BY score DESC, r.id"
    for label, shown in (("CWE", "r.name"), ("CAPEC", "r.name"), ("Technique", "r.name"),
                         ("DetectionRule", "r.title"), ("CVE", "r.description"))}
VECTOR_LABELS = set(VECTOR_QUERIES)
MAX_ROWS = 100
MAX_INPUT = 10_000      # a `limit` or `k` above its cap is clamped to it; one above this is refused
CWE_DEPTH = 12          # bound on CHILD_OF walks (the deepest CWE chain in the build is 5 edges)
FRONTIER_POINTS = 50    # cost/risk points a remediation plan lists



def _not_found(what: str, value: str, hint: str = "") -> dict:
    return {"found": False, "message": f"There is no {what} {value} in cybersec-kg.{(' ' + hint) if hint else ''}"}


def _rows(client: Client, query: str, params: dict | None = None, columns: list[str] | None = None) -> list:
    rows = client.run(" ".join(query.split()), params)
    return [dict(zip(columns, r)) for r in rows] if columns else rows


# ------------------------------------------------------------------ 1. CVE lookup

def cve_lookup(client: Client, cve_id: str) -> dict:
    """What the graph knows about one CVE: scores, KEV, weaknesses, advisories, products."""
    cve_id = check(cve_id, CVE, "cve_id", "CVE-2021-44228", case="upper")
    r = _rows(client, "MATCH (c:CVE {id: $id}) RETURN c.id, c.description, c.cvss_v31_score, c.cvss_v31_severity, "
              "c.epss_score, c.epss_percentile, c.in_kev, c.kev_date_added, c.kev_ransomware_use, c.published, c.status",
              {"id": cve_id}, ["id", "description", "cvss_v31", "severity", "epss", "epss_percentile", "in_kev",
                               "kev_date_added", "kev_ransomware_use", "published", "status"])
    if not r:
        return _not_found("CVE", cve_id, "NVD may not have published it, or the id may be wrong.")
    out = {"found": True, **r[0]}
    out["weaknesses"] = _rows(client, "MATCH (:CVE {id: $id})-[e:HAS_WEAKNESS]->(w) RETURN DISTINCT w.id, w.name "
                              "ORDER BY w.id", {"id": cve_id}, ["id", "name"])
    out["advisories"] = [x[0] for x in _rows(client, "MATCH (a:Advisory)-[:ALIASES]->(:CVE {id: $id}) RETURN a.id "
                                                     "ORDER BY a.id", {"id": cve_id})]
    out["affected_products"] = _rows(client, "MATCH (:CVE {id: $id})-[:AFFECTS_PRODUCT]->(p:Product) "
                                     "RETURN count(p)", {"id": cve_id})[0][0]
    out["sigma_rules"] = [x[0] for x in _rows(client, "MATCH (r:DetectionRule)-[:DETECTS_VULN]->(:CVE {id: $id}) "
                                                      "RETURN r.title ORDER BY r.title", {"id": cve_id})]
    # CTID's analysts: the technique used to exploit it, and what exploitation leads to
    out["attack_techniques"] = _rows(client, "MATCH (:CVE {id: $id})-[e:MAPS_TO_TECHNIQUE]->(t:Technique) "
                                     "WHERE e.source = 'ctid-mappings' RETURN t.id, t.name, e.mapping_types ORDER BY t.id",
                                     {"id": cve_id}, ["technique", "name", "roles"])
    return out


# ------------------------------------------------------------------ 2. package advisories

def package_advisories(client: Client, purl: str, version: str | None = None) -> dict:
    """Advisories on an open-source package; with `version`, only those that affect that version."""
    purl = check(purl, PURL, "purl", "pkg:pypi/pillow")
    if version is not None:
        version = check(version, VERSION, "version", "2.17.1 or 1.0.0-beta.2")
    from etl.lockfiles import from_purl, package_purl
    parsed = from_purl(purl + "@0")
    pid = package_purl(parsed[0], parsed[1]) if parsed else purl
    rows = _rows(client, "MATCH (p:Package {id: $id})-[e:AFFECTED_BY]->(a:Advisory) "
                 "OPTIONAL MATCH (a)-[:ALIASES]->(c:CVE) "
                 "RETURN a.id, a.kind, a.summary, a.status, e.ranges, e.versions, e.all_versions, p.ecosystem, "
                 "collect(c.id), max(c.epss_score), sum(CASE WHEN c.in_kev THEN 1 ELSE 0 END) ORDER BY a.id",
                 {"id": pid})
    if not rows:
        exists = _rows(client, "MATCH (p:Package {id: $id}) RETURN p.id", {"id": pid})
        return _not_found("package", pid) if not exists else {"found": True, "package": pid, "advisories": []}
    from etl.overlay import is_affected
    out = []
    for aid, kind, summary, status, ranges, versions, allv, eco, cves, epss, kev in rows:
        adv = {"advisory": aid, "status": status, "ranges": ranges, "versions": versions, "all_versions": allv}
        if version is not None and not is_affected(version, eco, adv):
            continue
        out.append({"advisory": aid, "kind": kind, "summary": summary, "cves": sorted(cves), "epss": epss,
                    "kev": bool(kev)})
    return {"found": True, "package": pid, "version": version, "advisories": out}


# ------------------------------------------------------------------ 3. lockfile / SBOM blast radius

LOCKFILE_NAMES = {"package-lock.json", "npm-shrinkwrap.json", "cargo.lock", "uv.lock", "bom.json", "sbom.json"}
SBOM_SUFFIXES = (".cdx.json", ".spdx.json")
SBOM_MAX_BYTES = 20_000_000


def sbom_root() -> Path:
    """The directory tree the SBOM tool may read: CYBERSEC_KG_SBOM_ROOT, or else the server's working directory.

    An MCP client often starts the server in the home directory or in /, which would open every lockfile
    of every project on the machine; so without CYBERSEC_KG_SBOM_ROOT those two are refused.
    """
    given = os.environ.get("CYBERSEC_KG_SBOM_ROOT")
    root = Path(given or os.getcwd()).expanduser().resolve()
    if not given and root in (Path(root.anchor), Path.home().resolve()):
        raise BadArgument(f"the server runs in {root}, too broad a tree to read lockfiles from; set "
                          "CYBERSEC_KG_SBOM_ROOT to the directory holding the projects to check")
    return root


def _lockfile_path(path) -> Path:
    """Only lockfiles and SBOMs, at most 20 MB, and only under `sbom_root()`.

    The tool reads a file on the machine the server runs on, so a client must not be able to point it at
    anything else (keys, configs, other users' files). The path is resolved first, so a symlink pointing
    out of the root is refused. A path outside the root and a missing file get the same answer, so the
    tool does not tell a client which files exist elsewhere. A relative path is taken under the root,
    not under the server's working directory.
    """
    if not isinstance(path, str) or not path.strip():
        raise BadArgument("path is a lockfile or SBOM on this machine, such as ~/project/uv.lock")
    root = sbom_root()
    p = Path(path.strip()).expanduser()
    p = (p if p.is_absolute() else root / p).resolve()
    name = p.name.lower()
    if name not in LOCKFILE_NAMES and not name.endswith(SBOM_SUFFIXES):
        raise BadArgument("path must be a lockfile or SBOM: package-lock.json, npm-shrinkwrap.json, Cargo.lock, "
                          "uv.lock, bom.json, sbom.json, *.cdx.json or *.spdx.json")
    if not p.is_relative_to(root) or not p.is_file():
        raise BadArgument(f"no lockfile or SBOM at {path} under {root} (the server's working directory, "
                          "or CYBERSEC_KG_SBOM_ROOT when set)")
    if p.stat().st_size > SBOM_MAX_BYTES:
        raise BadArgument(f"file is larger than {SBOM_MAX_BYTES // 1_000_000} MB")
    return p

def sbom_blast_radius(client: Client, path: str) -> dict:
    """Match a lockfile or SBOM on this machine against the graph (read-only: nothing is written)."""
    from etl.lockfiles import read
    from etl.overlay import fetch_advisories, fetch_cves, match
    sb = read(_lockfile_path(path))
    pkg_ids = sorted({c.package_id for c in sb.components.values()})
    adv = fetch_advisories(client, pkg_ids)
    findings = match(sb, adv, fetch_cves(client, sorted({x["advisory"] for v in adv.values() for x in v})))
    return {"format": sb.format, "components": len(sb.components), "dependency_links": len(sb.deps),
            "affected_components": len({f["component"] for f in findings}),
            "malicious": sorted({f["component"] for f in findings if f["kind"] == "malicious-package"}),
            "findings": findings[:MAX_ROWS], "more": max(0, len(findings) - MAX_ROWS)}


# ------------------------------------------------------------------ 4. KEV / EPSS triage

def kev_epss_triage(client: Client, min_epss: float = 0.5, kev_only: bool = False, limit: int = 20) -> dict:
    """CVEs most worth fixing first: by KEV, then EPSS, then CVSS."""
    min_epss, kev_only = as_float(min_epss, "min_epss (a probability)", 0.0, 1.0), as_flag(kev_only, "kev_only")
    limit = min(as_int(limit, "limit", 1, MAX_INPUT), MAX_ROWS)
    # nulls are ranked explicitly (a missing in_kev as false, a missing CVSS last): engines differ on
    # where a null sorts in DESC order. The ranking columns come last and are not returned.
    rows = _rows(client, "MATCH (c:CVE) WHERE c.epss_score >= $t AND (c.in_kev = true OR $kev_only = false) "
                 "WITH c, coalesce(c.in_kev, false) AS kev, coalesce(c.cvss_v31_score, -1.0) AS cvss_rank "
                 "RETURN c.id, kev, c.epss_score, c.cvss_v31_score, c.kev_vendor, c.kev_product, cvss_rank "
                 "ORDER BY kev DESC, c.epss_score DESC, cvss_rank DESC, c.id LIMIT 100",
                 {"t": min_epss, "kev_only": kev_only},
                 ["cve", "kev", "epss", "cvss_v31", "kev_vendor", "kev_product"])
    # a KEV CVE that EPSS has not scored cannot pass `epss >= t`; count them rather than drop them unsaid
    unscored = _rows(client, "MATCH (c:CVE) WHERE c.in_kev = true AND c.epss_score IS NULL RETURN count(c)")[0][0]
    return {"min_epss": min_epss, "kev_only": kev_only, "cves": rows[:limit],
            "kev_cves_without_epss": unscored}


# ------------------------------------------------------------------ 5. CWE subtree exposure

def cwe_subtree_exposure(client: Client, cwe_id: str) -> dict:
    """A weakness and everything more specific under it: how many CVEs and exploited CVEs fall there."""
    cwe_id = check(cwe_id, CWE, "cwe_id", "CWE-79", case="upper")
    top = _rows(client, "MATCH (w:CWE {id: $id}) RETURN w.name, w.abstraction, w.status", {"id": cwe_id})
    if not top:
        return _not_found("weakness", cwe_id)
    # *0..12 bounds the walk; the longest CWE CHILD_OF chain in the build is 5 edges, so nothing is cut off
    counts = _rows(client, f"MATCH (d:CWE)-[:CHILD_OF*0..{CWE_DEPTH}]->(:CWE {{id: $id}}) WITH DISTINCT d "
                   "OPTIONAL MATCH (c:CVE)-[:HAS_WEAKNESS]->(d) WITH d, c "
                   "RETURN count(DISTINCT d.id), count(DISTINCT c.id), "
                   "count(DISTINCT CASE WHEN c.in_kev THEN c.id END)", {"id": cwe_id})[0]
    # one row per CVE (it may sit under several CWEs of the subtree); a KEV CVE EPSS has not scored ranks last
    worst = _rows(client, f"MATCH (c:CVE)-[:HAS_WEAKNESS]->(d:CWE)-[:CHILD_OF*0..{CWE_DEPTH}]->(:CWE {{id: $id}}) "
                  "WHERE c.in_kev = true WITH c.id AS cve, c.epss_score AS epss, "
                  "coalesce(c.epss_score, -1.0) AS epss_rank, collect(DISTINCT d.id) AS via "
                  "RETURN cve, epss, via, epss_rank ORDER BY epss_rank DESC, cve LIMIT 10",
                  {"id": cwe_id}, ["cve", "epss", "via_cwe"])
    for w in worst:
        w["via_cwe"] = sorted(w["via_cwe"])
    return {"found": True, "cwe": cwe_id, "name": top[0][0], "abstraction": top[0][1],
            "weaknesses_in_subtree": counts[0], "cves": counts[1], "kev_cves": counts[2], "top_kev": worst}


# ------------------------------------------------------------------ 6. technique coverage

def technique_coverage(client: Client, technique_id: str) -> dict:
    """For one ATT&CK technique: who uses it, and what defends, detects and mitigates it."""
    technique_id = check(technique_id, TECHNIQUE, "technique_id", "T1059 or T1059.001", case="upper")
    t = _rows(client, "MATCH (t:Technique {id: $id}) RETURN t.name, t.status, t.domains", {"id": technique_id})
    if not t:
        return _not_found("ATT&CK technique", technique_id)
    q = lambda c: [x[0] for x in _rows(client, c, {"id": technique_id})]
    return {"found": True, "technique": technique_id, "name": t[0][0], "status": t[0][1],
            "d3fend_defences": q("MATCH (d:DefensiveTechnique)-[:COUNTERS]->(:Technique {id: $id}) "
                                 "RETURN DISTINCT d.name ORDER BY d.name"),
            "sigma_rules": _rows(client, "MATCH (r:DetectionRule)-[:DETECTS]->(:Technique {id: $id}) RETURN count(r)",
                                 {"id": technique_id})[0][0],
            "mitigations": q("MATCH (m:Mitigation)-[:MITIGATES]->(:Technique {id: $id}) RETURN m.name ORDER BY m.name"),
            "used_by_groups": q("MATCH (g:ThreatGroup)-[:USES]->(:Technique {id: $id}) RETURN g.name ORDER BY g.name"),
            "nist_controls": q("MATCH (s:SecurityControl)-[:IMPLEMENTED_BY]->(:DefensiveTechnique)-[:COUNTERS]->"
                               "(:Technique {id: $id}) RETURN DISTINCT s.label ORDER BY s.label"),
            # CTID's NIST SP 800-53 -> ATT&CK mitigations, and the CSF 2.0 outcomes that cite those controls
            "nist_controls_mitigating": q("MATCH (s:SecurityControl)-[e:MITIGATES]->(:Technique {id: $id}) "
                                          "WHERE e.source = 'ctid-mappings' RETURN s.label ORDER BY s.label"),
            "csf_outcomes": q("MATCH (c:CSFSubcategory)-[:REFERENCES_CONTROL]->(:SecurityControl)-[e:MITIGATES]->"
                              "(:Technique {id: $id}) WHERE e.source = 'ctid-mappings' AND c.status = 'active' "
                              "RETURN DISTINCT c.id ORDER BY c.id")}


# ------------------------------------------------------------------ 7. coverage gaps

def d3fend_sigma_coverage_gap(client: Client, tactic: str | None = None, limit: int = 25) -> dict:
    """Live Enterprise techniques with neither a D3FEND defence nor a Sigma rule, most used by threat groups first."""
    if tactic is not None and not (isinstance(tactic, str) and re.fullmatch(r"[A-Za-z &-]{3,40}", tactic)):
        raise BadArgument("tactic is an ATT&CK tactic name such as 'Credential Access'")
    limit = min(as_int(limit, "limit", 1, MAX_INPUT), MAX_ROWS)
    gap = ("MATCH (t:Technique)-[:IN_TACTIC]->(x:Tactic) WHERE t.status = 'active' "
           "AND x.domain = 'enterprise-attack' AND ($tactic = '' OR x.name = $tactic) "
           "AND NOT EXISTS { MATCH (:DefensiveTechnique)-[:COUNTERS]->(t) } "
           "AND NOT EXISTS { MATCH (:DetectionRule)-[:DETECTS]->(t) } ")
    params = {"tactic": tactic or ""}
    rows = _rows(client, gap + "OPTIONAL MATCH (g:ThreatGroup)-[:USES]->(t) "
                 "RETURN t.id, t.name, count(DISTINCT g.id) AS groups ORDER BY groups DESC, t.id LIMIT 100",
                 params, ["technique", "name", "groups_using"])
    total = _rows(client, gap + "RETURN count(DISTINCT t.id)", params)[0][0]   # counted, not fetched
    if tactic and not rows and not _rows(client, "MATCH (x:Tactic {name: $n}) RETURN x.id", {"n": tactic}):
        return _not_found("ATT&CK tactic", tactic)
    return {"tactic": tactic, "gaps": rows[:limit], "total": total}


# ------------------------------------------------------------------ 8. NIST control impact

def nist_control_impact(client: Client, control_id: str) -> dict:
    """What one NIST SP 800-53 control reaches: the D3FEND defences behind it and the ATT&CK techniques they counter,
    and, separately, the techniques CTID maps the control to directly (`ctid_mitigates`)."""
    control_id = check(control_id, CONTROL, "control_id", "ac-2 or ac-2.1", case="lower")
    c = _rows(client, "MATCH (s:SecurityControl {id: $id}) RETURN s.label, s.title, s.baseline_low, "
              "s.baseline_moderate, s.baseline_high", {"id": control_id})
    if not c:
        return _not_found("NIST SP 800-53 control", control_id)
    defences = _rows(client, "MATCH (:SecurityControl {id: $id})-[e:IMPLEMENTED_BY]->(d:DefensiveTechnique) "
                     "RETURN d.id, d.name, e.mapping ORDER BY d.id", {"id": control_id}, ["id", "name", "mapping"])
    reach = _rows(client, "MATCH (:SecurityControl {id: $id})-[:IMPLEMENTED_BY]->(:DefensiveTechnique)-[:COUNTERS]->"
                  "(t:Technique) WITH DISTINCT t RETURN count(t), "
                  "count(CASE WHEN EXISTS { MATCH (:ThreatGroup)-[:USES]->(t) } THEN 1 END)", {"id": control_id})[0]
    ctid = _rows(client, "MATCH (:SecurityControl {id: $id})-[e:MITIGATES]->(t:Technique) "
                 "WHERE e.source = 'ctid-mappings' WITH DISTINCT t RETURN count(t), "
                 "count(CASE WHEN EXISTS { MATCH (:ThreatGroup)-[:USES]->(t) } THEN 1 END)", {"id": control_id})[0]
    return {"found": True, "control": c[0][0], "title": c[0][1],
            "baselines": [b for b, on in zip(("low", "moderate", "high"), c[0][2:]) if on],
            "d3fend_defences": defences, "techniques_countered": reach[0], "of_which_used_by_groups": reach[1],
            "ctid_mitigates": {"techniques": ctid[0], "of_which_used_by_groups": ctid[1]}}


# ------------------------------------------------------------------ 9. attack paths

def _twin_flows(client: Client) -> list[tuple[str, str, str]]:
    return [tuple(r) for r in _rows(client, "MATCH (s:Asset)-[:OPENS]->(f:NetworkFlow)-[:REACHES]->(d:Asset) "
                                            "RETURN s.id, f.id, d.id ORDER BY f.id")]


def attack_paths_to_crown_jewels(client: Client, asset_id: str | None = None) -> dict:
    """Shortest routes from the internet to each crown-jewel asset (or to one), over the twin's flows."""
    if asset_id is not None:
        asset_id = check(asset_id, ASSET, "asset_id", "datacrownjewels-002", case="lower")
        if not _rows(client, "MATCH (a:Asset {id: $id}) RETURN a.id", {"id": asset_id}):
            return _not_found("asset", asset_id)
    targets = [asset_id] if asset_id else [r[0] for r in _rows(
        client, "MATCH (a:Asset) WHERE a.is_crown_jewel = true RETURN a.id ORDER BY a.id")]
    adj: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for s, f, d in _twin_flows(client):
        adj[s].append((f, d))
    # breadth-first from the internet; keep every parent at the shortest distance
    dist, parents, queue = {"internet": 0}, defaultdict(list), deque(["internet"])
    while queue:
        u = queue.popleft()
        for f, v in sorted(adj[u]):
            if v not in dist:
                dist[v] = dist[u] + 1
                queue.append(v)
            if dist[v] == dist[u] + 1:
                parents[v].append(u)

    memo: dict[str, list[list[str]]] = {"internet": [["internet"]]}

    def routes(v: str, cap: int = 10) -> list[list[str]]:
        """Up to `cap` shortest routes to v; memoised, so shared prefixes are walked once."""
        if v not in memo:
            out = []
            for p in sorted(set(parents[v])):
                out.extend(r + [v] for r in routes(p, cap)[:cap - len(out)])
                if len(out) >= cap:
                    break
            memo[v] = out
        return memo[v]

    res = []
    for t in targets:
        res.append({"asset": t, "reachable": t in dist, "hops": dist.get(t),
                    "shortest_routes": routes(t) if t in dist else []})
    return {"from": "internet", "targets": res}


# ------------------------------------------------------------------ 10. minimum cut

def min_cut_to_crown_jewel(client: Client, asset_id: str) -> dict:
    """The fewest network flows that, closed, leave no route from the internet to this asset (exact).

    Each flow lists every remediation action that closes it (`remediations`, by id); `remediation` is
    the first of them, or None. `reachable` is false when no route reaches the asset at all, so a
    min cut of 0 is not read as "already safe by closing nothing" without saying why.
    """
    asset_id = check(asset_id, ASSET, "asset_id", "datacrownjewels-002", case="lower")
    if asset_id == "internet":
        raise BadArgument("asset_id is the asset to protect; the internet is where every route starts")
    if not _rows(client, "MATCH (a:Asset {id: $id}) RETURN a.id", {"id": asset_id}):
        return _not_found("asset", asset_id)
    edges = _twin_flows(client)
    size, cut = min_cut(edges, "internet", asset_id)
    ends: dict[str, tuple[str, str]] = {}
    for s, f, d in sorted(edges):           # a flow with several ends is listed with the first of them
        ends.setdefault(f, (s, d))
    closable: dict[str, list[str]] = defaultdict(list)
    for rid, f in _rows(client, "MATCH (r:RemediationAction)-[:CLOSES]->(f:NetworkFlow) "
                                "RETURN r.id, f.id ORDER BY f.id, r.id"):
        closable[f].append(rid)
    flows = []
    for f in cut:
        rs = sorted(closable.get(f, []))
        flows.append({"flow": f, "from": ends[f][0], "to": ends[f][1], "remediation": rs[0] if rs else None,
                      "remediations": rs})
    # every route crosses at least one flow, each of capacity 1: a cut of 0 means there is no route
    return {"found": True, "asset": asset_id, "reachable": size > 0, "min_cut": size, "flows_to_close": flows}


# ------------------------------------------------------------------ 11. Pareto remediation plan

def _remediation_items(client: Client, kev_only: bool) -> tuple[list[dict], list[str]]:
    """One item per upgrade, and the components more than one upgrade applies to (risk would then not add up).

    The query yields a row per (action, component, asset, advisory, CVE). Risk is counted once per
    (action, CVE), at the criticality of the most critical asset running the component: OSV often
    publishes a GHSA and a PYSEC record for the same CVE, and counting per advisory would credit one
    upgrade with that CVE twice. An advisory with no CVE is keyed by its own id (EPSS 0).
    """
    rows = _rows(client, "MATCH (r:RemediationAction)-[:APPLIES_TO]->(s:SBOMComponent)<-[:RUNS]-(a:Asset) "
                 "MATCH (r)-[:REMEDIATES]->(adv:Advisory) OPTIONAL MATCH (adv)-[:ALIASES]->(c:CVE) "
                 "RETURN r.id, r.cost_hours, s.id, a.criticality, adv.id, c.id, coalesce(c.epss_score, 0.0), "
                 "coalesce(c.cvss_v31_score, 0.0), CASE WHEN c.in_kev THEN 1 ELSE 0 END "
                 "ORDER BY r.id, adv.id, c.id, s.id")
    per: dict[tuple[str, str], list] = {}
    actions_of: dict[str, set] = defaultdict(set)
    for rid, cost, comp, crit, adv, cve, epss, cvss, kev in rows:
        actions_of[comp].add(rid)
        cur = per.setdefault((rid, cve or adv), [cost, int(crit or 1), float(epss or 0), float(cvss or 0), kev])
        cur[1] = max(cur[1], int(crit or 1))
    items: dict[str, dict] = {}
    for (rid, _), (cost, crit, epss, cvss, kev) in sorted(per.items()):
        # criticality starts at the floor (1) and rises only with CVEs that count, so in kev_only
        # mode a skipped non-KEV CVE does not lend the item its asset's criticality
        it = items.setdefault(rid, {"id": rid, "cost": max(0, int(cost or 0)), "criticality": 1,
                                    "risk": 0.0, "max_cvss": 0.0, "kev": 0, "cves": 0})
        if kev_only and not kev:
            continue
        it["criticality"] = max(it["criticality"], crit)
        it["risk"] += epss * crit
        it["max_cvss"] = max(it["max_cvss"], cvss)
        it["kev"] += 1 if kev else 0
        it["cves"] += 1                     # distinct CVEs, and advisories that have none
    shared = sorted(c for c, rs in actions_of.items() if len(rs) > 1)
    return [i for i in items.values() if i["risk"] > 0 or (kev_only and i["kev"])], shared


def pareto_remediation_plan(client: Client, budget_hours: int, kev_only: bool = False) -> dict:
    """The upgrades that remove the most exploitation risk within a budget of engineering hours, exactly.

    Risk of an upgrade = sum over the distinct CVEs it fixes of the CVE's EPSS,
    times the criticality (1-5) of the most critical asset that runs the
    component; a CVE behind two advisories (a GHSA and a PYSEC record, say)
    counts once. Also reports what ranking by CVSS or by risk per hour would
    have removed with the same budget. `frontier` holds at most 50 points,
    sampled evenly from the cheapest to the full budget (`frontier_truncated`).
    """
    budget, kev_only = as_int(budget_hours, "budget_hours", 1, MAX_BUDGET), as_flag(kev_only, "kev_only")
    items, shared = _remediation_items(client, kev_only)
    items.sort(key=lambda i: i["id"])
    value, chosen, frontier = knapsack(items, budget)
    cost = sum(i["cost"] for i in items if i["id"] in set(chosen))
    total = round(sum(i["risk"] for i in items), 4)
    return {"budget_hours": budget, "kev_only": kev_only, "risk_removed": value, "risk_total": total,
            "hours_used": cost, "actions": chosen,
            # exact only when no component has two upgrades: their risk would otherwise be counted twice
            "exact": not shared, "components_with_several_upgrades": shared[:MAX_ROWS],
            "baselines": {"greedy_by_cvss": greedy(items, budget, lambda i: (-i["max_cvss"], i["id"])),
                          "greedy_by_risk_per_hour": greedy(items, budget, by_risk_per_hour)},
            "frontier": _sample(frontier, FRONTIER_POINTS), "frontier_truncated": len(frontier) > FRONTIER_POINTS}


def _sample(points: list, n: int) -> list:
    """At most `n` of `points`, evenly spread by position, keeping the first (0 hours) and the last (the most
    risk the budget removes), so the low-budget end is not dropped."""
    if len(points) <= n:
        return points
    return [points[round(i * (len(points) - 1) / (n - 1))] for i in range(n)]


# ------------------------------------------------------------------ 12. semantic search

def embed_query(text: str) -> list[float]:
    """The query vector for `text` (with the nomic `search_query: ` prefix), from the local Ollama."""
    from etl.embed import MODEL, ollama_url, query_text
    body = json.dumps({"model": MODEL, "input": [query_text(text)]}).encode()
    req = urllib.request.Request(f"{ollama_url()}/api/embed", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())["embeddings"][0]



def semantic_search(client: Client, text: str, label: str = "Technique", k: int = 10) -> dict:
    """Registry entries whose text is closest in meaning to `text` (vector search)."""
    if not isinstance(label, str) or label not in VECTOR_LABELS:
        raise BadArgument(f"label must be one of {sorted(VECTOR_LABELS)}")
    if not isinstance(text, str) or not 3 <= len(text.strip()) <= 500:
        raise BadArgument("text must be 3 to 500 characters")
    text = text.strip()
    k = min(as_int(k, "k", 1, MAX_INPUT), 25)
    vec = embed_query(text)
    rows = _rows(client, VECTOR_QUERIES[label], {"v": vec}, ["id", "name", "score"])
    return {"text": text, "label": label, "matches": rows[:k]}


def default_client() -> Client:
    import yaml
    cfg = yaml.safe_load((Path(__file__).parent / "config.yaml").read_text())["graph"]
    return Client(os.environ.get("CYBERSEC_KG_URL", cfg["url"]), cfg.get("graph", "default"))


def __getattr__(name: str):
    # research_papers and its routes live in research_tool.py (which imports the helpers above);
    # loaded on first use so `tools.research_papers` keeps working without a circular import.
    if name in ("research_papers", "RESEARCH_ROUTES", "CAPEC"):
        from mcp_server import research_tool
        return getattr(research_tool, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
