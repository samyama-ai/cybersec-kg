"""Bring your own lockfile or SBOM: one command, matched against cybersec-kg.

    python -m etl.overlay path/to/package-lock.json --name my-app [--url http://127.0.0.1:8080]
    python -m etl.overlay Cargo.lock --name my-service --dry-run     # report only, write nothing

What it does:
  1. reads the file (etl.lockfiles: package-lock.json, Cargo.lock, uv.lock,
     CycloneDX JSON, SPDX JSON);
  2. asks the running graph for every OSV advisory on those packages, and
     for the CVEs behind them (KEV flag, EPSS);
  3. decides, version by version, whether each component is affected
     (etl.versions), the same check the twin uses;
  4. writes the project into the graph as an overlay: one Asset (kind
     "repository"), its SBOMComponent nodes with RUNS / INSTANCE_OF /
     DEPENDS_ON / VULNERABLE_TO edges, all tagged overlay = <name>. Loading
     the same name again replaces the previous overlay;
  5. prints a report, worst first: malicious packages, then actively
     exploited (KEV) bugs, then by EPSS, each with the dependency path that
     pulls the package in. The same report is saved as JSON with --json.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import deque
from pathlib import Path

from .loader import Client, lit
from .lockfiles import Sbom, read
from .versions import affected

CHUNK = 300


def fetch_advisories(client: Client, package_ids: list[str]) -> dict[str, list[dict]]:
    """Advisories on these packages. The ids come from a lockfile, so they are bound ($ids), never pasted."""
    out: dict[str, list[dict]] = {}
    for i in range(0, len(package_ids), CHUNK):
        rows = client.run(
            "MATCH (p:Package)-[e:AFFECTED_BY]->(a:Advisory) WHERE p.id IN $ids "
            "RETURN p.id, a.id, a.kind, a.summary, a.status, e.ranges, e.versions, e.all_versions",
            {"ids": package_ids[i:i + CHUNK]})
        for pid, aid, kind, summary, status, ranges, versions, allv in rows:
            out.setdefault(pid, []).append({"advisory": aid, "kind": kind, "summary": summary, "status": status,
                                            "ranges": ranges, "versions": versions, "all_versions": allv})
    return out


def fetch_cves(client: Client, advisory_ids: list[str]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for i in range(0, len(advisory_ids), CHUNK):
        rows = client.run(
            "MATCH (a:Advisory)-[:ALIASES]->(c:CVE) WHERE a.id IN $ids "
            "RETURN a.id, c.id, c.in_kev, c.epss_score, c.kev_ransomware_use", {"ids": advisory_ids[i:i + CHUNK]})
        for aid, cid, kev, epss, ransom in rows:
            out.setdefault(aid, []).append({"cve": cid, "kev": bool(kev), "epss": epss, "ransomware": ransom})
    return out


def is_affected(version: str, ecosystem: str | None, adv: dict) -> bool | None:
    if adv.get("status") == "withdrawn":
        return False
    if adv.get("ranges"):
        return affected(version, adv["ranges"], ecosystem or "")
    if adv.get("versions"):
        return version in adv["versions"]
    return True if adv.get("all_versions") else None


def path_to(sb: Sbom, key: str) -> list[str]:
    """Shortest chain direct dependency -> ... -> key (just [key] when it is direct)."""
    parents: dict[str, list[str]] = {}
    for a, b in sb.deps:
        parents.setdefault(b, []).append(a)
    seen, queue = {key: None}, deque([key])
    while queue:
        cur = queue.popleft()
        if sb.components[cur].direct:
            chain = [cur]
            while seen[chain[-1]] is not None:
                chain.append(seen[chain[-1]])
            return chain
        for p in sorted(parents.get(cur, [])):
            if p not in seen:
                seen[p] = cur
                queue.append(p)
    return [key]


def match(sb: Sbom, advisories: dict[str, list[dict]], cves: dict[str, list[dict]]) -> list[dict]:
    findings = []
    for key, c in sorted(sb.components.items()):
        for adv in advisories.get(c.package_id, []):
            hit = is_affected(c.version, c.ecosystem, adv)
            if not hit:
                continue
            cv = cves.get(adv["advisory"], [])
            findings.append({
                "component": key, "direct": c.direct, "scope": c.scope, "advisory": adv["advisory"],
                "kind": adv["kind"], "summary": adv["summary"], "cves": [x["cve"] for x in cv],
                "kev": any(x["kev"] for x in cv), "ransomware": any(x["ransomware"] == "Known" for x in cv),
                "epss": max((x["epss"] or 0 for x in cv), default=None) if cv else None,
                "path": path_to(sb, key)})
    findings.sort(key=lambda f: (f["kind"] != "malicious-package", not f["kev"], -(f["epss"] or 0), f["component"]))
    return findings


def write_overlay(client: Client, name: str, sb: Sbom, findings: list[dict], known: set[str]) -> None:
    client.run(f"MATCH (n {{overlay: {lit(name)}}}) DETACH DELETE n")
    tag = {"overlay": name, "source": "overlay"}
    client.run(f"CREATE (:Asset {lit({'id': name, 'name': name, 'kind': 'repository', 'lockfile': sb.format, **tag})})")
    nid = lambda k: f"{name}/{k}"
    rows = [{"id": nid(k), "purl": k, "name": c.name, "version": c.version, "ecosystem": c.ecosystem or c.ptype,
             "direct": c.direct, "scope": c.scope, "pkg": c.package_id, **tag} for k, c in sb.components.items()]
    for i in range(0, len(rows), 500):
        chunk = rows[i:i + 500]
        client.run(f"UNWIND {lit(chunk)} AS r CREATE (n:SBOMComponent {{id: r.id}}) "
                   "SET n.purl = r.purl, n.name = r.name, n.version = r.version, n.ecosystem = r.ecosystem, "
                   "n.direct = r.direct, n.scope = r.scope, n.overlay = r.overlay, n.source = r.source")
        client.run(f"UNWIND {lit([r['id'] for r in chunk])} AS cid MATCH (a:Asset {{id: {lit(name)}}}), "
                   "(s:SBOMComponent {id: cid}) CREATE (a)-[:RUNS {source: 'overlay'}]->(s)")
        inst = [{"s": r["id"], "p": r["pkg"]} for r in chunk if r["pkg"] in known]
        if inst:
            client.run(f"UNWIND {lit(inst)} AS r MATCH (s:SBOMComponent {{id: r.s}}), (p:Package {{id: r.p}}) "
                       "CREATE (s)-[:INSTANCE_OF {source: 'overlay'}]->(p)")
    deps = [{"a": nid(a), "b": nid(b)} for a, b in sorted(sb.deps)]
    for i in range(0, len(deps), 500):
        client.run(f"UNWIND {lit(deps[i:i + 500])} AS r MATCH (a:SBOMComponent {{id: r.a}}), (b:SBOMComponent {{id: r.b}}) "
                   "CREATE (a)-[:DEPENDS_ON {source: 'overlay'}]->(b)")
    vul = [{"s": nid(f["component"]), "a": f["advisory"]} for f in findings]
    for i in range(0, len(vul), 500):
        client.run(f"UNWIND {lit(vul[i:i + 500])} AS r MATCH (s:SBOMComponent {{id: r.s}}), (a:Advisory {{id: r.a}}) "
                   "CREATE (s)-[:VULNERABLE_TO {source: 'overlay'}]->(a)")


def report(name: str, sb: Sbom, findings: list[dict]) -> str:
    comps = {f["component"] for f in findings}
    lines = [f"{name}: {sb.format}, {len(sb.components)} components "
             f"({sum(c.direct for c in sb.components.values())} direct), {len(sb.deps)} dependency links",
             f"  affected components: {len(comps)}; advisories: {len({f['advisory'] for f in findings})}; "
             f"malicious packages: {len({f['component'] for f in findings if f['kind'] == 'malicious-package'})}; "
             f"with an actively exploited (KEV) CVE: {len({f['component'] for f in findings if f['kev']})}"]
    for f in findings[:15]:
        flag = "MALICIOUS" if f["kind"] == "malicious-package" else "KEV" if f["kev"] else "vuln"
        epss = f" EPSS {f['epss']:.2f}" if f["epss"] is not None else ""
        via = "direct" if len(f["path"]) == 1 else "pulled in by " + " -> ".join(p.split("/")[-1] for p in f["path"][:-1])
        lines.append(f"  [{flag:9}] {f['component']}  {f['advisory']} {','.join(f['cves'][:2])}{epss}  ({via})")
    if len(findings) > 15:
        lines.append(f"  ... {len(findings) - 15} more in the JSON report")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="match a lockfile or SBOM against cybersec-kg")
    ap.add_argument("file", type=Path)
    ap.add_argument("--name", help="overlay name (default: the file's parent folder)")
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--graph", default="default")
    ap.add_argument("--dry-run", action="store_true", help="report only; do not write the overlay")
    ap.add_argument("--json", type=Path, help="also write the full report here")
    a = ap.parse_args(argv)
    name = a.name or a.file.resolve().parent.name
    sb = read(a.file)
    client = Client(a.url, a.graph)
    pkg_ids = sorted({c.package_id for c in sb.components.values()})
    advisories = fetch_advisories(client, pkg_ids)
    cves = fetch_cves(client, sorted({x["advisory"] for v in advisories.values() for x in v}))
    findings = match(sb, advisories, cves)
    if not a.dry_run:
        known = set(r[0] for i in range(0, len(pkg_ids), CHUNK)
                    for r in client.run("MATCH (p:Package) WHERE p.id IN $ids RETURN p.id", {"ids": pkg_ids[i:i + CHUNK]}))
        write_overlay(client, name, sb, findings, known)
    print(report(name, sb, findings))
    if a.json:
        a.json.write_text(json.dumps({"name": name, "format": sb.format, "components": len(sb.components),
                                      "findings": findings}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
