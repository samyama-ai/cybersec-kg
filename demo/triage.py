"""SecOps triage walkthrough: from a project's SBOM to a fix plan, using only the MCP tools.

    CYBERSEC_KG_URL=http://127.0.0.1:8080 python -m demo.triage                       # the example SBOM
    CYBERSEC_KG_URL=http://127.0.0.1:8080 python -m demo.triage path/to/Cargo.lock --budget 80
    ... --json triage.json                                                            # everything, as data

Five steps, each one call (or a few) to the tools in mcp_server/tools.py, so
every number printed comes from the graph:

  1. what in the project is malicious or actively exploited, and the dependency
     path that pulls it in                                  (sbom_blast_radius)
  2. for each actively exploited CVE: severity, exploitation probability,
     ransomware use, the ATT&CK techniques CTID's analysts map it to, and
     the research papers about it            (cve_lookup, research_papers)
  3. for those techniques: the D3FEND defences, Sigma rules, NIST SP 800-53
     controls and CSF 2.0 outcomes that exist against them, and the gaps
                                                            (technique_coverage)
  4. in the synthetic enterprise: how an attacker on the internet reaches the
     crown jewels, and the fewest flows to close             (attack_paths_to_crown_jewels,
                                                              min_cut_to_crown_jewel)
  5. the most risk the budget can remove, exactly, against ranking by CVSS
                                                            (pareto_remediation_plan)

The example SBOM (demo/example-sbom.cdx.json) is a made-up project; steps 4 and
5 run on the synthetic OpenSecOps-Twin, not on any real network.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from mcp_server import tools as T

EXAMPLE = Path(__file__).with_name("example-sbom.cdx.json")


def short(purl: str) -> str:
    return purl.split("/")[-1]


def run(sbom: Path, budget: int, out=print) -> dict:
    c = T.default_client()
    res: dict = {"sbom": str(sbom)}

    out(f"1. What is in {sbom.name} that matters")
    br = T.sbom_blast_radius(c, str(sbom))
    res["blast_radius"] = br
    kev = [f for f in br["findings"] if f["kev"]]
    out(f"   {br['components']} components, {br['affected_components']} with an advisory; "
        f"{len(br['malicious'])} malicious; {len({f['component'] for f in kev})} with an actively exploited CVE")
    for m in br["malicious"]:
        out(f"   MALICIOUS  {short(m)}  remove it: a known malicious package, not a bug")
    seen = set()
    for f in kev:
        for cve in f["cves"]:
            if (f["component"], cve) in seen:
                continue
            seen.add((f["component"], cve))
            via = "direct" if len(f["path"]) == 1 else "via " + " -> ".join(short(p) for p in f["path"][:-1])
            out(f"   KEV        {short(f['component']):38} {cve:16} ({via})")

    out("\n2. The exploited CVEs, and what an attacker does with them (CTID)")
    cves = sorted({cve for f in kev for cve in f["cves"]})
    res["cves"] = {}
    techniques: Counter = Counter()
    for cve in cves:
        info = T.cve_lookup(c, cve)
        res["cves"][cve] = info
        ransom = " ransomware" if info.get("kev_ransomware_use") == "Known" else ""
        out(f"   {cve}  CVSS {info.get('cvss_v31')}  EPSS {info.get('epss')}{ransom}")
        for t in info.get("attack_techniques", []):
            techniques[t["technique"]] += 1
            out(f"      {t['technique']:10} {t['name'][:45]:45} {', '.join(t['roles'])}")
        if not info.get("attack_techniques"):
            out("      no CTID mapping for this CVE")
        rp = T.research_papers(c, cve, paper_text_only=True, limit=1)
        res["cves"][cve]["research"] = rp
        if rp.get("papers"):
            top = rp["papers"][0]
            out(f"      research: {rp['papers_total']} papers (paper text only); most direct: "
                f"\"{top['title'][:60]}\" ({top['year']}), via {top['route']}")

    out("\n3. What exists against those techniques")
    res["techniques"] = {}
    for tid, _ in sorted(techniques.items(), key=lambda kv: (-kv[1], kv[0])):
        cov = T.technique_coverage(c, tid)
        res["techniques"][tid] = cov
        gaps = [w for w, k in (("no D3FEND defence", "d3fend_defences"), ("no Sigma rule", "sigma_rules"),
                               ("no NIST control", "nist_controls_mitigating")) if not cov.get(k)]
        out(f"   {tid:10} {cov['name'][:38]:38} D3FEND {len(cov['d3fend_defences']):3}  Sigma {cov['sigma_rules']:4}  "
            f"800-53 {len(cov['nist_controls_mitigating']):3}  CSF {len(cov['csf_outcomes']):3}"
            + (f"   GAP: {'; '.join(gaps)}" if gaps else ""))

    out("\n4. In the synthetic enterprise: routes to the crown jewels")
    paths = T.attack_paths_to_crown_jewels(c)
    res["attack_paths"] = paths
    reach = [t for t in paths["targets"] if t["reachable"]]
    out(f"   {len(reach)} of {len(paths['targets'])} crown-jewel assets are reachable from the internet")
    nearest = min(reach, key=lambda t: (t["hops"], t["asset"])) if reach else None
    if nearest:
        out(f"   nearest: {nearest['asset']} in {nearest['hops']} hops: {' -> '.join(nearest['shortest_routes'][0])}")
        cut = T.min_cut_to_crown_jewel(c, nearest["asset"])
        res["min_cut"] = cut
        out(f"   closing {cut['min_cut']} flows cuts every route to it: "
            + ", ".join(f"{x['flow']} ({x['from']} -> {x['to']})" for x in cut["flows_to_close"][:4])
            + (" ..." if len(cut["flows_to_close"]) > 4 else ""))

    out(f"\n5. The most risk {budget} engineering hours can remove (exact)")
    plan = T.pareto_remediation_plan(c, budget)
    res["plan"] = plan
    b = plan["baselines"]
    out(f"   exact plan: {plan['risk_removed']} of {plan['risk_total']} risk removed with {len(plan['actions'])} upgrades, "
        f"{plan['hours_used']} h")
    out(f"   ranking by CVSS would remove {b['greedy_by_cvss']}; by risk per hour {b['greedy_by_risk_per_hour']}")
    return res


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SBOM -> exploited CVEs -> techniques -> coverage -> fix plan")
    ap.add_argument("sbom", nargs="?", type=Path, default=EXAMPLE)
    ap.add_argument("--budget", type=int, default=40, help="engineering hours for step 5")
    ap.add_argument("--json", type=Path, help="also write every tool result here")
    a = ap.parse_args(argv)
    res = run(a.sbom, a.budget)
    if a.json:
        a.json.write_text(json.dumps(res, indent=2, default=str) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
