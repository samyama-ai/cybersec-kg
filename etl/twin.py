"""OpenSecOps-Twin: a deterministic, synthetic 500-asset enterprise (schema layer 6).

Nothing here describes a real organisation. A fixed seed regenerates exactly
the same assets, flows and software, so benchmark numbers are reproducible.

- 500 assets in five zones, plus one `internet` asset as the attacker's start.
- Network flows follow a plausible segmentation (internet -> DMZ -> K8s-Prod
  -> IAM / Data), plus a few deliberate misconfigurations (DMZ -> Data,
  OT-Gateway -> Data) so the graph holds real attack paths to cut.
- Software is real: each service runs packages taken from the OSV layer at
  real versions. About a quarter are pinned to a version an advisory names
  as vulnerable; the rest to a fixing release. VULNERABLE_TO is then
  computed for every component against every advisory of its package, using
  etl.versions, not copied from the choice.
- RemediationAction nodes: an upgrade per vulnerable component and a
  segmentation change per misconfigured flow, with deterministic costs.

Every node carries overlay = "opensecops-twin" and source = "opensecops-twin".
"""
from __future__ import annotations

import json
import random
from collections import defaultdict

from .model import Graph
from .versions import affected, key

SEED = 20261116
OVERLAY = "opensecops-twin"
ZONES = [  # name, trust level, asset count, asset kinds
    ("DMZ", 1, 70, ["service", "host"]),
    ("K8s-Prod", 2, 270, ["service", "k8s-node"]),
    ("IAM", 3, 40, ["service", "host"]),
    ("Data-Crown-Jewels", 4, 70, ["database", "service"]),
    ("OT-Gateway", 3, 50, ["ot-gateway", "host"]),
]
UPGRADE_HOURS = {"Maven": 12, "PyPI": 6, "npm": 4, "Go": 6, "crates.io": 6}


def _candidates(g: Graph) -> list[tuple[str, str, str, str]]:
    """(package id, ecosystem, vulnerable version, fixed version) from OSV, CVE-linked first."""
    kev = {k[1] for k, p in g.nodes.items() if k[0] == "CVE" and p.get("in_kev")}
    cves = defaultdict(set)
    for (sl, si, rel, dl, di) in g.edges:
        if rel == "ALIASES" and sl == "Advisory":
            cves[si].add(di)
    out = []
    for (sl, si, rel, dl, di), props in sorted(g.edges.items()):
        if rel != "AFFECTED_BY" or sl != "Package" or g.nodes.get(("Advisory", di), {}).get("kind") != "vulnerability":
            continue
        eco = g.nodes[("Package", si)].get("ecosystem")
        if eco not in UPGRADE_HOURS or not cves.get(di):
            continue
        intro = [v for v in props.get("introduced") or [] if v != "0"]
        fixed = props.get("fixed") or []
        if intro and fixed:
            out.append((si, eco, intro[0], fixed[-1], bool(cves[di] & kev)))
    # the "safe" version is the highest fix across all of the package's advisories,
    # so that a component pinned to it is not still hit by a later advisory
    best_fix: dict[str, str] = {}
    for (sl, si, rel, dl, di), props in g.edges.items():
        if rel == "AFFECTED_BY" and sl == "Package":
            eco = g.nodes[("Package", si)].get("ecosystem")
            for f in props.get("fixed") or []:
                if key(f, eco) is not None and (si not in best_fix or key(f, eco) > key(best_fix[si], eco)):
                    best_fix[si] = f
    seen, pool = set(), []
    for c in sorted(out, key=lambda c: (not c[4], c[0])):   # packages with a KEV CVE first
        if c[0] not in seen and c[0] in best_fix:
            seen.add(c[0])
            pool.append((c[0], c[1], c[2], best_fix[c[0]]))
    return pool


def build_twin(g: Graph, seed: int = SEED, kev_packages: int = 40, other_packages: int = 160) -> dict:
    rnd = random.Random(seed)
    pool = _candidates(g)
    pool = pool[:kev_packages] + rnd.sample(pool[kev_packages:], min(other_packages, max(0, len(pool) - kev_packages)))
    common = dict(overlay=OVERLAY, source=OVERLAY)
    g.node("Asset", "internet", name="Internet", kind="internet", criticality=0, is_crown_jewel=False,
           internet_exposed=True, **common)
    assets: dict[str, list[str]] = {}
    for zone, trust, n, kinds in ZONES:
        g.node("SecurityZone", zone, name=zone, trust_level=trust, **common)
        ids = []
        for i in range(1, n + 1):
            aid = f"{zone.lower().replace('-', '')}-{i:03d}"
            kind = kinds[0] if rnd.random() < 0.75 else kinds[1]
            jewel = zone == "Data-Crown-Jewels" and kind == "database" and i <= 20
            g.node("Asset", aid, name=aid, kind=kind, criticality=5 if jewel else rnd.randint(1, 4),
                   is_crown_jewel=jewel, internet_exposed=zone == "DMZ" and rnd.random() < 0.6,
                   owner_team=f"team-{rnd.randint(1, 12):02d}", **common)
            g.edge(("Asset", aid), "IN_ZONE", ("SecurityZone", zone), source=OVERLAY)
            ids.append(aid)
        assets[zone] = ids
    flows, n_flow = [], 0

    def flow(a: str, b: str, port: int, misconfigured: bool = False) -> str:
        nonlocal n_flow
        n_flow += 1
        fid = f"flow-{n_flow:05d}"
        g.node("NetworkFlow", fid, port=port, protocol="tcp", misconfigured=misconfigured, **common)
        g.edge(("Asset", a), "OPENS", ("NetworkFlow", fid), source=OVERLAY)
        g.edge(("NetworkFlow", fid), "REACHES", ("Asset", b), source=OVERLAY)
        flows.append((fid, misconfigured))
        return fid

    dmz, k8s, iam, data, ot = (assets[z] for z, *_ in ZONES)
    for a in dmz:
        if g.nodes[("Asset", a)]["internet_exposed"]:
            flow("internet", a, 443)
        for b in rnd.sample(k8s, 2):
            flow(a, b, 8080)
    for a in k8s:
        for b in rnd.sample(k8s, 3):
            if b != a:
                flow(a, b, 8080)
        if rnd.random() < 0.6:
            for b in rnd.sample(data, rnd.randint(1, 2)):
                flow(a, b, 5432)
        flow(a, rnd.choice(iam), 636)
    for a in iam:
        for b in rnd.sample(data, 3):
            flow(a, b, 5432)
    for a in rnd.sample(ot, 10):
        flow(a, rnd.choice(k8s), 8883)
    for a, b in zip(rnd.sample(dmz, 5), rnd.sample(data, 5)):        # misconfigurations
        flow(a, b, 5432, misconfigured=True)
    for a, b in zip(rnd.sample(ot, 3), rnd.sample(data, 3)):
        flow(a, b, 1433, misconfigured=True)

    # software: real packages at real versions, vulnerability computed afterwards
    adv_of = defaultdict(list)
    for (sl, si, rel, dl, di), props in g.edges.items():
        if rel == "AFFECTED_BY" and sl == "Package":
            adv_of[si].append((di, props.get("ranges")))
    n_comp = n_vuln_edges = 0
    vulnerable_components = []
    for zone, *_ in ZONES:
        for a in assets[zone]:
            if g.nodes[("Asset", a)]["kind"] in ("k8s-node",):
                continue
            for pkg, eco, bad, good in rnd.sample(pool, min(len(pool), rnd.randint(3, 8))):
                ver = bad if rnd.random() < 0.25 else good
                cid = f"{a}/{pkg}@{ver}"
                g.node("SBOMComponent", cid, purl=f"{pkg}@{ver}", name=g.nodes[("Package", pkg)].get("name"),
                       version=ver, ecosystem=eco, **common)
                g.edge(("Asset", a), "RUNS", ("SBOMComponent", cid), source=OVERLAY)
                g.edge(("SBOMComponent", cid), "INSTANCE_OF", ("Package", pkg), source=OVERLAY)
                n_comp += 1
                hits = []
                for adv, ranges in adv_of[pkg]:
                    if ranges and affected(ver, ranges, eco):
                        g.edge(("SBOMComponent", cid), "VULNERABLE_TO", ("Advisory", adv), source=OVERLAY)
                        hits.append(adv)
                n_vuln_edges += len(hits)
                if hits:
                    vulnerable_components.append((cid, eco, hits))
    # remediation actions
    for i, (cid, eco, hits) in enumerate(vulnerable_components, 1):
        rid = f"rem-upgrade-{i:05d}"
        g.node("RemediationAction", rid, kind="upgrade", cost_hours=UPGRADE_HOURS[eco] + rnd.randint(0, 6),
               disruption=rnd.choice(["low", "low", "medium"]), **common)
        g.edge(("RemediationAction", rid), "APPLIES_TO", ("SBOMComponent", cid), source=OVERLAY)
        for adv in hits:
            g.edge(("RemediationAction", rid), "REMEDIATES", ("Advisory", adv), source=OVERLAY)
    seg = 0
    for fid, mis in flows:
        if mis:
            seg += 1
            rid = f"rem-segment-{seg:03d}"
            g.node("RemediationAction", rid, kind="segment", cost_hours=4, disruption="medium", **common)
            g.edge(("RemediationAction", rid), "CLOSES", ("NetworkFlow", fid), source=OVERLAY)
    return {"seed": seed, "assets": sum(len(v) for v in assets.values()), "flows": len(flows),
            "misconfigured_flows": sum(1 for _, m in flows if m), "package_pool": len(pool),
            "components": n_comp, "vulnerable_components": len(vulnerable_components),
            "vulnerable_to_edges": n_vuln_edges, "remediation_actions": len(vulnerable_components) + seg}
