"""Bridge-coverage audit: how much of the chain CVE -> CWE -> CAPEC -> ATT&CK holds.

    python -m etl.audit            # reads build/, writes build/audit.json

Computed from build/*.jsonl in plain Python, so the numbers do not depend on
the engine; `--check URL` re-asks a few of them in Cypher against a loaded
server and fails if the engine disagrees.

"Live" means not deprecated, obsolete or revoked. "Via ancestors" lets a CVE's
CWE reach CAPEC through any CWE above it in the CHILD_OF hierarchy.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEAD = {"Deprecated", "Obsolete", "deprecated", "revoked"}


def pct(a: int, b: int) -> str:
    return f"{a:,} / {b:,} ({100 * a / b:.1f}%)" if b else f"{a} / 0"


def audit(build: Path) -> dict:
    nodes = {}
    for line in (build / "nodes.jsonl").open():
        n = json.loads(line)
        nodes[(n["labels"][0], n["props"]["id"])] = n["props"]
    out_e: dict[tuple[str, str], dict[str, list]] = defaultdict(lambda: defaultdict(list))
    for line in (build / "edges.jsonl").open():
        e = json.loads(line)
        out_e[tuple(e["src"])][e["rel"]].append((tuple(e["dst"]), e["props"]))
    live = lambda k: nodes.get(k, {}).get("status") not in DEAD

    def ancestors(cwe: tuple[str, str]) -> set:
        seen, stack = {cwe}, [cwe]
        while stack:
            for dst, _ in out_e[stack.pop()].get("CHILD_OF", []):
                if dst not in seen:
                    seen.add(dst)
                    stack.append(dst)
        return seen

    def capecs(cwes) -> set:
        return {d for c in cwes for d, _ in out_e[c].get("EXPLOITED_BY", []) if live(d)}

    def techniques(caps) -> set:
        return {d for c in caps for d, _ in out_e[c].get("MAPS_TO_TECHNIQUE", []) if live(d)}

    r: dict[str, dict] = {}
    # CWE -> CAPEC
    cwes = [k for k in nodes if k[0] == "CWE" and live(k) and not nodes[k].get("is_placeholder")]
    with_capec = [k for k in cwes if capecs([k])]
    who = defaultdict(int)
    for k in cwes:
        for _, p in out_e[k].get("EXPLOITED_BY", []):
            who["+".join(sorted(p.get("asserted_by", [])))] += 1
    r["cwe_to_capec"] = {"live CWE weaknesses with a live CAPEC": pct(len(with_capec), len(cwes)),
                         "CWE->CAPEC edges by who asserts them": dict(who)}
    # CAPEC -> ATT&CK
    caps = [k for k in nodes if k[0] == "CAPEC" and live(k)]
    maps = [(k, d, p) for k in caps for d, p in out_e[k].get("MAPS_TO_TECHNIQUE", [])]
    tgt_status = defaultdict(int)
    for _, d, _ in maps:
        tgt_status[nodes.get(d, {}).get("status", "missing")] += 1
    who = defaultdict(int)
    for _, _, p in maps:
        who["+".join(sorted(p.get("asserted_by", [])))] += 1
    r["capec_to_attack"] = {
        "live CAPEC patterns with a live technique": pct(sum(1 for k in caps if techniques([k])), len(caps)),
        "CAPEC->technique edges by technique status": dict(tgt_status),
        "CAPEC->technique edges by who asserts them": dict(who)}
    # ATT&CK techniques
    techs = [k for k in nodes if k[0] == "Technique" and live(k)]
    reached = {t for k in cwes for t in techniques(capecs([k]))}
    inbound = defaultdict(lambda: defaultdict(int))
    for src, rels in out_e.items():
        for rel, lst in rels.items():
            for d, _ in lst:
                if d[0] in ("Technique", "CVE"):
                    inbound[d][(src[0], rel)] += 1
    r["attack"] = {
        "live techniques reachable from some CWE": pct(len(reached), len(techs)),
        "live techniques with a mitigation": pct(sum(1 for t in techs if inbound[t][("Mitigation", "MITIGATES")]), len(techs)),
        "live techniques with a detection strategy":
            pct(sum(1 for t in techs if inbound[t][("DetectionStrategy", "DETECTS")]), len(techs))}
    # KEV CVEs end to end
    kev = [k for k in nodes if k[0] == "CVE" and nodes[k].get("in_kev")]
    weak = {k: [d for d, _ in out_e[k].get("HAS_WEAKNESS", [])] for k in kev}
    direct_cap = {k: capecs([d for d in weak[k] if d[0] == "CWE"]) for k in kev}
    anc_cap = {k: capecs(set().union(*(ancestors(d) for d in weak[k] if d[0] == "CWE"))) for k in kev}
    tech_d = {k: techniques(direct_cap[k]) for k in kev}
    tech_a = {k: techniques(anc_cap[k]) for k in kev}
    defended = lambda ts: any(inbound[t][("Mitigation", "MITIGATES")] for t in ts)
    detected = lambda ts: any(inbound[t][("DetectionStrategy", "DETECTS")] for t in ts)
    r["kev_chain"] = {
        "KEV CVEs": len(kev),
        "with any CWE": pct(sum(1 for k in kev if weak[k]), len(kev)),
        "  ...only a grouping or placeholder, no weakness":
            pct(sum(1 for k in kev if weak[k] and not any(d[0] == "CWE" and not nodes.get(d, {}).get("is_placeholder")
                                                         for d in weak[k])), len(kev)),
        "reach a CAPEC (direct CWE)": pct(sum(1 for k in kev if direct_cap[k]), len(kev)),
        "reach a CAPEC (CWE or its ancestors)": pct(sum(1 for k in kev if anc_cap[k]), len(kev)),
        "reach an ATT&CK technique (direct)": pct(sum(1 for k in kev if tech_d[k]), len(kev)),
        "reach an ATT&CK technique (via ancestors)": pct(sum(1 for k in kev if tech_a[k]), len(kev)),
        "  ...and a technique with a mitigation": pct(sum(1 for k in kev if defended(tech_a[k])), len(kev)),
        "  ...and a technique with a detection strategy": pct(sum(1 for k in kev if detected(tech_a[k])), len(kev)),
        "median techniques per reaching CVE (via ancestors)":
            sorted(len(v) for v in tech_a.values() if v)[len([v for v in tech_a.values() if v]) // 2]
            if any(tech_a.values()) else 0}
    # CTID's hand-made KEV -> ATT&CK mappings against the CWE -> CAPEC route.
    # Compared at the parent technique, since CTID often names a sub-technique
    # (T1059.001) where CAPEC names its parent (T1059).
    ctid = {k: {d for d, p in out_e[k].get("MAPS_TO_TECHNIQUE", []) if p.get("source") == "ctid-mappings"}
            for k in kev}
    mapped = [k for k in kev if ctid[k]]
    if mapped:
        parent = lambda ts: {t[1].split(".")[0] for t in ts}
        agree_d = [k for k in mapped if tech_d[k] and parent(ctid[k]) & parent(tech_d[k])]
        agree_a = [k for k in mapped if tech_a[k] and parent(ctid[k]) & parent(tech_a[k])]
        sizes = sorted(len(ctid[k]) for k in mapped)
        types = Counter(t for k in mapped for _, p in out_e[k].get("MAPS_TO_TECHNIQUE", [])
                        if p.get("source") == "ctid-mappings" for t in p.get("mapping_types", []))
        top = Counter(t[1] for k in mapped for t in ctid[k]).most_common(5)
        r["ctid_vs_chain"] = {
            "KEV CVEs with a CTID mapping": pct(len(mapped), len(kev)),
            "...that the CWE->CAPEC route also reaches (direct CWE)": pct(sum(1 for k in mapped if tech_d[k]), len(mapped)),
            "...(CWE or its ancestors)": pct(sum(1 for k in mapped if tech_a[k]), len(mapped)),
            "...where the two share a technique (direct CWE)": pct(len(agree_d), len(mapped)),
            "...where the two share a technique (CWE or its ancestors)": pct(len(agree_a), len(mapped)),
            "KEV CVEs that gain a technique only through CTID (none via direct CWE)":
                pct(sum(1 for k in mapped if not tech_d[k]), len(kev)),
            "KEV CVEs reaching a technique by either route (direct CWE or CTID)":
                pct(sum(1 for k in kev if tech_d[k] or ctid[k]), len(kev)),
            "median techniques per mapped CVE (CTID)": sizes[len(sizes) // 2],
            "CTID mapping types": dict(sorted(types.items())),
            "techniques CTID maps most KEV CVEs to": [f"{t} ({n})" for t, n in top]}
        # ... and on to NIST SP 800-53 (CTID's mitigations) and NIST CSF 2.0 (its informative references)
        mitig = defaultdict(set)
        for src, rels in out_e.items():
            if src[0] == "SecurityControl":
                for t, p in rels.get("MITIGATES", []):
                    if p.get("source") == "ctid-mappings":
                        mitig[t].add(src)
        csf_of = defaultdict(set)
        for src, rels in out_e.items():
            if src[0] == "CSFSubcategory" and nodes.get(src, {}).get("status") != "withdrawn":
                for ctl, _ in rels.get("REFERENCES_CONTROL", []):
                    csf_of[ctl].add(src)
        to_ctl = {k: set().union(*(mitig[t] for t in ctid[k])) for k in mapped}
        to_csf = {k: set().union(*(csf_of[x] for x in to_ctl[k])) if to_ctl[k] else set() for k in mapped}
        r["ctid_vs_chain"]["KEV CVEs with a CTID technique that an 800-53 control mitigates"] = \
            pct(sum(1 for k in mapped if to_ctl[k]), len(kev))
        r["ctid_vs_chain"]["...and a CSF 2.0 outcome that references that control"] = \
            pct(sum(1 for k in mapped if to_csf[k]), len(kev))
    # defence end of the chain: D3FEND COUNTERS, and a NIST control behind the defence
    countered = {t for t, ins in inbound.items() if ins[("DefensiveTechnique", "COUNTERS")]}
    controlled = set()
    for src, rels in out_e.items():
        if src[0] == "SecurityControl":
            for dt, _ in rels.get("IMPLEMENTED_BY", []):
                for dst, lst in [(d, None) for d, _ in out_e[dt].get("COUNTERS", [])]:
                    controlled.add(dst)
    ent = [t for t in techs if "enterprise-attack" in (nodes[t].get("domains") or [])]
    r["defence"] = {
        "live Enterprise techniques countered by a D3FEND technique": pct(sum(1 for t in ent if t in countered), len(ent)),
        "...and with a NIST 800-53 control behind that defence": pct(sum(1 for t in ent if t in controlled), len(ent)),
        "KEV CVEs whose chain reaches a countered technique (direct CWE)":
            pct(sum(1 for k in kev if tech_d[k] & countered), len(kev)),
        "KEV CVEs whose chain reaches a countered technique (via ancestors)":
            pct(sum(1 for k in kev if tech_a[k] & countered), len(kev)),
        "KEV CVEs with the full chain to a NIST control (direct CWE)":
            pct(sum(1 for k in kev if tech_d[k] & controlled), len(kev)),
        "KEV CVEs with the full chain to a NIST control (via ancestors)":
            pct(sum(1 for k in kev if tech_a[k] & controlled), len(kev))}
    # detection: SigmaHQ rules
    sigma_on = defaultdict(int)
    for src, rels in out_e.items():
        if src[0] == "DetectionRule" and nodes.get(src, {}).get("status") != "deprecated":
            for t, _ in rels.get("DETECTS", []):
                sigma_on[nodes.get(t, {}).get("status", "missing")] += 1
    ruled = {t for t, ins in inbound.items() if ins[("DetectionRule", "DETECTS")]}
    kev_rule = sum(1 for k in kev if any(sl == "DetectionRule" for (sl, rel) in inbound[k] if rel == "DETECTS_VULN"))
    r["detection"] = {
        "live Enterprise techniques with a Sigma rule": pct(sum(1 for t in ent if t in ruled), len(ent)),
        "Sigma rule->technique links by technique status": dict(sigma_on),
        "KEV CVEs with a Sigma rule for that exact CVE": pct(kev_rule, len(kev)),
        "KEV CVEs whose chain reaches a technique with a Sigma rule (direct CWE)":
            pct(sum(1 for k in kev if tech_d[k] & ruled), len(kev))}
    # supply chain: OSV advisories, packages and how they meet KEV
    adv = [k for k in nodes if k[0] == "Advisory"]
    mal = [k for k in adv if nodes[k].get("kind") == "malicious-package"]
    vuln = [k for k in adv if nodes[k].get("kind") != "malicious-package"]
    cve_of = {k: [d for d, _ in out_e[k].get("ALIASES", [])] for k in vuln}
    pkgs_of_cve = defaultdict(set)
    for src, rels in out_e.items():
        if src[0] == "Package":
            for a, _ in rels.get("AFFECTED_BY", []):
                for c in cve_of.get(a, []):
                    pkgs_of_cve[c].add(src)
    kev_pk = [k for k in kev if pkgs_of_cve.get(k)]
    top = sorted(((len({k for k in kev if p in pkgs_of_cve.get(k, ())}), p[1])
                  for p in {p for k in kev_pk for p in pkgs_of_cve[k]}), reverse=True)[:5]
    r["supply_chain"] = {
        "OSV advisories": f"{len(adv):,} ({len(mal):,} malicious-package reports, {len(vuln):,} vulnerabilities)",
        "vulnerability advisories with a CVE id": pct(sum(1 for k in vuln if cve_of[k]), len(vuln)),
        "KEV CVEs that affect an open-source package in OSV": pct(len(kev_pk), len(kev)),
        "packages with the most KEV CVEs": [f"{p} ({n})" for n, p in top]}
    r["_raw"] = {"kev_reach_technique_direct": sum(1 for k in kev if tech_d[k]),
                 "capec_edges_to_revoked_or_deprecated": tgt_status.get("revoked", 0) + tgt_status.get("deprecated", 0)}
    return r


CHECKS = {  # name in _raw -> Cypher that must return the same number
    "kev_reach_technique_direct":
        "MATCH (c:CVE {in_kev: true})-[:HAS_WEAKNESS]->(w:CWE)-[:EXPLOITED_BY]->(p:CAPEC)-[:MAPS_TO_TECHNIQUE]->(t:Technique) "
        "WHERE NOT p.status IN ['Deprecated','Obsolete'] AND t.status = 'active' RETURN count(DISTINCT c)",
    "capec_edges_to_revoked_or_deprecated":
        "MATCH (p:CAPEC)-[e:MAPS_TO_TECHNIQUE]->(t:Technique) WHERE NOT p.status IN ['Deprecated','Obsolete'] "
        "AND t.status IN ['revoked','deprecated'] RETURN count(e)",
}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="bridge-coverage audit over build/")
    ap.add_argument("--check", metavar="URL", help="re-ask the key numbers of a loaded server in Cypher")
    ap.add_argument("--build", type=Path, default=Path(os.environ.get("CYBERSEC_BUILD_DIR") or ROOT / "build"))
    a = ap.parse_args(argv)
    r = audit(a.build)
    (a.build / "audit.json").write_text(json.dumps(r, indent=2) + "\n")
    for section, vals in r.items():
        if section.startswith("_"):
            continue
        print(f"\n[{section}]")
        for k, v in vals.items():
            print(f"  {k}: {v}")
    if a.check:
        from .loader import Client
        c, bad = Client(a.check, "default"), 0
        for name, q in CHECKS.items():
            got = c.run(q)[0][0]
            ok = got == r["_raw"][name]
            bad += not ok
            print(f"engine check {name}: python {r['_raw'][name]} vs cypher {got} -> {'OK' if ok else 'MISMATCH'}")
        return 1 if bad else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
