"""Parsers for the MITRE catalogs: CWE (XML), CAPEC (XML), ATT&CK (STIX 2.1 JSON).

Every record is loaded, with `status` saying when it is deprecated, revoked
or obsolete (schema convention C4). Bridge edges record who asserted them
(C2): CWE and CAPEC both publish the CWE<->CAPEC link, CAPEC and ATT&CK both
publish the CAPEC<->ATT&CK link.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from ..model import Graph

CWE_HIERARCHY_VIEWS = {"1000", "1194"}   # Complete Weakness Hierarchy, Hardware Design (schema: CHILD_OF)


def _text(el: ET.Element | None) -> str | None:
    if el is None:
        return None
    t = " ".join("".join(el.itertext()).split())
    return t or None


def load_cwe(g: Graph, path: Path) -> dict:
    z = zipfile.ZipFile(path)
    root = ET.fromstring(z.read(z.namelist()[0]))
    ns = root.tag.split("}")[0] + "}"
    meta = {"version": root.get("Version"), "date": root.get("Date")}
    for w in root.iter(ns + "Weakness"):
        cid = f"CWE-{w.get('ID')}"
        g.node("CWE", cid, name=w.get("Name"), abstraction=w.get("Abstraction"), structure=w.get("Structure"),
               status=w.get("Status"), description=_text(w.find(ns + "Description")),
               likelihood_of_exploit=_text(w.find(ns + "Likelihood_Of_Exploit")), is_placeholder=False,
               source="mitre-cwe")
        for r in w.iter(ns + "Related_Weakness"):
            if r.get("Nature") == "ChildOf" and r.get("View_ID") in CWE_HIERARCHY_VIEWS:
                g.edge(("CWE", cid), "CHILD_OF", ("CWE", f"CWE-{r.get('CWE_ID')}"), source="mitre-cwe",
                       view=r.get("View_ID"), ordinal=r.get("Ordinal"))
        for r in w.iter(ns + "Related_Attack_Pattern"):
            g.edge(("CWE", cid), "EXPLOITED_BY", ("CAPEC", f"CAPEC-{r.get('CAPEC_ID')}"),
                   source="mitre-cwe", asserted_by="mitre-cwe")
    # CWE 5.0 renamed categories to <Grouping> (same ids: CWE-264 is now the
    # obsolete grouping "Permissions, Privileges, and Access Controls"). Views
    # list groupings and weaknesses as members; groupings list weaknesses.
    kind = {f"CWE-{w.get('ID')}": "CWE" for w in root.iter(ns + "Weakness")}
    for gr in root.iter(ns + "Grouping"):
        gid = f"CWE-{gr.get('ID')}"
        kind[gid] = "CWEGrouping"
        g.node("CWEGrouping", gid, name=gr.get("Name"), status=gr.get("Status"),
               description=_text(gr.find(ns + "Summary")), source="mitre-cwe")
    for v in root.iter(ns + "View"):
        vid = f"CWE-{v.get('ID')}"
        kind[vid] = "CWEView"
        g.node("CWEView", vid, name=v.get("Name"), type=v.get("Type"), status=v.get("Status"), source="mitre-cwe")
    for parent in (*root.iter(ns + "Grouping"), *root.iter(ns + "View")):
        pid = f"CWE-{parent.get('ID')}"
        for m in parent.iter(ns + "Has_Member"):
            mid = f"CWE-{m.get('CWE_ID')}"
            g.edge((kind.get(mid, "CWE"), mid), "MEMBER_OF", (kind[pid], pid), source="mitre-cwe",
                   view=m.get("View_ID"))
    g.cwe_kind = kind   # lets other sources point at a grouping when they cite its id
    # NVD's two placeholders, so a CVE pointing at them is counted, not lost
    for pid, name in (("NVD-CWE-noinfo", "Insufficient Information"), ("NVD-CWE-Other", "Other")):
        g.node("CWE", pid, name=name, is_placeholder=True, status="placeholder", source="nvd")
    return meta


def load_capec(g: Graph, path: Path) -> dict:
    root = ET.parse(path).getroot()
    ns = root.tag.split("}")[0] + "}"
    meta = {"version": root.get("Version"), "date": root.get("Date")}
    for p in root.iter(ns + "Attack_Pattern"):
        pid = f"CAPEC-{p.get('ID')}"
        g.node("CAPEC", pid, name=p.get("Name"), abstraction=p.get("Abstraction"), status=p.get("Status"),
               description=_text(p.find(ns + "Description")),
               likelihood_of_attack=_text(p.find(ns + "Likelihood_Of_Attack")),
               typical_severity=_text(p.find(ns + "Typical_Severity")), source="mitre-capec")
        for r in p.iter(ns + "Related_Attack_Pattern"):
            if r.get("Nature") == "ChildOf":
                g.edge(("CAPEC", pid), "CHILD_OF", ("CAPEC", f"CAPEC-{r.get('CAPEC_ID')}"), source="mitre-capec")
        for r in p.iter(ns + "Related_Weakness"):
            g.edge(("CWE", f"CWE-{r.get('CWE_ID')}"), "EXPLOITED_BY", ("CAPEC", pid),
                   source="mitre-capec", asserted_by="mitre-capec")
        for m in p.iter(ns + "Taxonomy_Mapping"):
            if m.get("Taxonomy_Name") != "ATTACK":
                continue
            entry = _text(m.find(ns + "Entry_ID"))
            if entry and re.fullmatch(r"\d{4}(\.\d{3})?", entry):
                g.edge(("CAPEC", pid), "MAPS_TO_TECHNIQUE", ("Technique", f"T{entry}"),
                       source="mitre-capec", asserted_by="mitre-capec")
    return meta


def _ext_id(o: dict, source: str = "mitre-attack") -> str | None:
    return next((e.get("external_id") for e in o.get("external_references", [])
                 if e.get("source_name") == source and e.get("external_id")), None)


def _status(o: dict) -> str:
    return "revoked" if o.get("revoked") else "deprecated" if o.get("x_mitre_deprecated") else "active"


STIX_LABEL = {"attack-pattern": "Technique", "x-mitre-tactic": "Tactic", "course-of-action": "Mitigation",
              "intrusion-set": "ThreatGroup", "malware": "Software", "tool": "Software", "campaign": "Campaign",
              "x-mitre-detection-strategy": "DetectionStrategy", "x-mitre-analytic": "Analytic",
              "x-mitre-data-component": "DataComponent", "x-mitre-data-source": "DataSource"}


def load_attack(g: Graph, paths: list[Path]) -> dict:
    meta: dict[str, str] = {}
    for path in paths:
        objs = json.loads(path.read_text())["objects"]
        domain = path.stem                      # enterprise-attack | mobile-attack | ics-attack
        coll = next((o for o in objs if o["type"] == "x-mitre-collection"), {})
        meta[domain] = coll.get("x_mitre_version")
        ref: dict[str, tuple[str, str]] = {}    # stix id -> (label, external id)
        tactic_by_phase: dict[tuple[str, str], str] = {}
        # live objects first, so a revoked object never overwrites a live one sharing its id
        for o in sorted(objs, key=lambda o: _status(o) != "active"):
            label = STIX_LABEL.get(o["type"])
            ext = _ext_id(o) if label else None
            if not label or not ext:
                continue
            ref[o["id"]] = (label, ext)
            common = dict(name=o.get("name"), status=_status(o), source="mitre-attack")
            if label == "Technique":
                sub = bool(o.get("x_mitre_is_subtechnique"))
                g.node(label, ext, also=("SubTechnique",) if sub else (), stix_id=o["id"],
                       description=o.get("description"), platforms=o.get("x_mitre_platforms"),
                       is_subtechnique=sub, version=o.get("x_mitre_version"), **common)
                g.nodes[(label, ext)].setdefault("domains", [])
                if domain not in g.nodes[(label, ext)]["domains"]:
                    g.nodes[(label, ext)]["domains"].append(domain)
                for kc in o.get("kill_chain_phases", []):
                    g.edge((label, ext), "IN_TACTIC", ("Tactic", f"{kc['kill_chain_name']}:{kc['phase_name']}"),
                           source="mitre-attack")
                for e in o.get("external_references", []):
                    if e.get("source_name") == "capec" and e.get("external_id"):
                        g.edge(("CAPEC", e["external_id"]), "MAPS_TO_TECHNIQUE", (label, ext),
                               source="mitre-attack", asserted_by="mitre-attack")
            elif label == "Tactic":
                g.node(label, ext, shortname=o.get("x_mitre_shortname"), domain=domain,
                       description=o.get("description"), **common)
                chain = {"enterprise-attack": "mitre-attack", "mobile-attack": "mitre-mobile-attack",
                         "ics-attack": "mitre-ics-attack"}[domain]
                tactic_by_phase[(chain, o.get("x_mitre_shortname"))] = ext
            elif label == "Software":
                g.node(label, ext, kind=o["type"], aliases=o.get("x_mitre_aliases"),
                       platforms=o.get("x_mitre_platforms"), **common)
            elif label == "ThreatGroup":
                g.node(label, ext, aliases=o.get("aliases"), description=o.get("description"), **common)
            elif label == "Campaign":
                g.node(label, ext, first_seen=o.get("first_seen"), last_seen=o.get("last_seen"), **common)
            elif label == "Analytic":
                g.node(label, ext, platforms=o.get("x_mitre_platforms"), **common)
            else:
                g.node(label, ext, domains=o.get("x_mitre_domains"), **common)
        # resolve the placeholder tactic keys written above to real tactic ids
        for key in [k for k in g.edges if k[2] == "IN_TACTIC" and k[3] == "Tactic" and ":" in k[4]]:
            chain, phase = key[4].split(":", 1)
            props = g.edges.pop(key)
            tid = tactic_by_phase.get((chain, phase))
            if tid:
                g.edges[(key[0], key[1], "IN_TACTIC", "Tactic", tid)] = props
        for o in objs:
            if o["type"] == "x-mitre-detection-strategy" and o["id"] in ref:
                for a in o.get("x_mitre_analytic_refs", []):
                    if a in ref:
                        g.edge(ref[o["id"]], "HAS_ANALYTIC", ref[a], source="mitre-attack")
            if o["type"] == "x-mitre-analytic" and o["id"] in ref:
                for ls in o.get("x_mitre_log_source_references", []) or []:
                    dc = ref.get(ls.get("x_mitre_data_component_ref"))
                    if dc:
                        g.edge(ref[o["id"]], "READS_LOG", dc, source="mitre-attack",
                               log_source=ls.get("name"), channel=ls.get("channel"))
            if o["type"] != "relationship" or o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            s, t, rt = ref.get(o["source_ref"]), ref.get(o["target_ref"]), o["relationship_type"]
            if not s or not t:
                continue
            if rt == "subtechnique-of":
                g.edge(s, "CHILD_OF", t, source="mitre-attack")
            elif rt in ("uses", "mitigates", "detects", "attributed-to"):
                g.edge(s, rt.upper().replace("-", "_"), t, source="mitre-attack",
                       description=(o.get("description") or "")[:1000] or None)
    return meta
