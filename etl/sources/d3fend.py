"""MITRE D3FEND (JSON-LD ontology) -> defensive techniques, tactics, digital artifacts,
artifact links, the COUNTERS inference, and D3FEND's NIST SP 800-53 Rev 5 mapping.

D3FEND states relations two ways, and both are read: as direct properties
(`d3f:analyzes: d3f:Process`) and as OWL restrictions in rdfs:subClassOf
(`owl:onProperty d3f:executes; owl:someValuesFrom d3f:ExecutableScript`).

COUNTERS is inferred, the way D3FEND relates the two sides: a defensive
technique D counters an ATT&CK technique O when some artifact O interacts
with is the artifact D acts on, or a more specific kind of it (a subclass).
Each edge keeps both artifacts, so it can be explained from the two edges
behind it. Only each technique's own stated relations are used, not ones
inherited from parent classes.
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from ..model import Graph

TACTICS = ("Model", "Harden", "Detect", "Isolate", "Deceive", "Evict", "Restore")
NOT_ARTIFACT_RELATIONS = {"d3f:enables", "d3f:preceded-by", "d3f:broader", "d3f:narrower", "d3f:related",
                          "d3f:exactly", "d3f:member-of", "d3f:kb-reference", "d3f:kb-article",
                          "d3f:has-link", "d3f:synonym", "d3f:display-order"}


def _ids(v) -> list[str]:
    if isinstance(v, dict):
        return [v["@id"]] if "@id" in v else []
    if isinstance(v, list):
        return [x["@id"] for x in v if isinstance(x, dict) and "@id" in x]
    return []


def _local(i: str) -> str:
    return i.split(":", 1)[1] if ":" in i else i


def _oscal_id(label: str) -> str | None:
    """'AC-17(8)' -> 'ac-17.8'; 'AC-2' -> 'ac-2' (NIST OSCAL catalog ids)."""
    m = re.fullmatch(r"([A-Z]{2})-(\d+)(?:\((\d+)\))?", label.strip())
    return None if not m else f"{m[1].lower()}-{m[2]}" + (f".{m[3]}" if m[3] else "")


def load_d3fend(g: Graph, path: Path, version_path: Path | None = None) -> dict:
    graph = json.loads(path.read_text())["@graph"]
    by = {o["@id"]: o for o in graph}
    parents: dict[str, list[str]] = defaultdict(list)
    rels: dict[str, list[tuple[str, str]]] = defaultdict(list)   # class -> [(property, target)]
    for o in graph:
        for p in _ids(o.get("rdfs:subClassOf")):
            if p.startswith("_:"):
                r = by.get(p, {})
                if r.get("@type") == "owl:Restriction":
                    for t in _ids(r.get("owl:someValuesFrom")):
                        rels[o["@id"]].append((r["owl:onProperty"]["@id"], t))
            else:
                parents[o["@id"]].append(p)
        for k, v in o.items():
            if k.startswith("d3f:"):
                for t in _ids(v):
                    rels[o["@id"]].append((k, t))
    children: dict[str, list[str]] = defaultdict(list)
    for c, ps in parents.items():
        for p in ps:
            children[p].append(c)

    def below(root: str) -> set[str]:
        out, stack = {root}, [root]
        while stack:
            for c in children.get(stack.pop(), []):
                if c not in out:
                    out.add(c)
                    stack.append(c)
        return out

    artifacts = below("d3f:DigitalArtifact")
    tactic_ids = {f"d3f:{t}" for t in TACTICS}
    defs = {i: o for i, o in by.items() if o.get("d3f:d3fend-id") and i not in tactic_ids}
    offensive = {i: o["d3f:attack-id"] for i, o in by.items()
                 if isinstance(o.get("d3f:attack-id"), str) and re.fullmatch(r"T\d{4}(\.\d{3})?", o["d3f:attack-id"])}

    # 27 D3FEND ids (all D3A-...) are carried by two classes each; merging the pair
    # would make a class its own parent. A shared id gets the class name appended.
    shared = Counter(o["d3f:d3fend-id"] for o in defs.values())
    nid = {i: (o["d3f:d3fend-id"] if shared[o["d3f:d3fend-id"]] == 1 else f"{o['d3f:d3fend-id']}/{_local(i)}")
           for i, o in defs.items()}
    for t in TACTICS:
        g.node("DefensiveTactic", t, name=t, source="mitre-d3fend")
    for a in artifacts:
        g.node("DigitalArtifact", _local(a), name=by.get(a, {}).get("rdfs:label") or _local(a),
               definition=by.get(a, {}).get("d3f:definition"), source="mitre-d3fend")
        for p in parents.get(a, []):
            if p in artifacts:
                g.edge(("DigitalArtifact", _local(a)), "CHILD_OF", ("DigitalArtifact", _local(p)), source="mitre-d3fend")
    acts_on: dict[str, set[str]] = defaultdict(set)
    for i, o in defs.items():
        did = nid[i]
        g.node("DefensiveTechnique", did, name=o.get("rdfs:label"), definition=o.get("d3f:definition"),
               d3fend_id=o["d3f:d3fend-id"], d3f_class=_local(i), source="mitre-d3fend")
        for p in parents.get(i, []):
            if p in defs:
                g.edge(("DefensiveTechnique", did), "CHILD_OF", ("DefensiveTechnique", nid[p]),
                       source="mitre-d3fend")
        for prop, t in rels.get(i, []):
            if prop == "d3f:enables" and t in tactic_ids:
                g.edge(("DefensiveTechnique", did), "IN_DEFENSIVE_TACTIC", ("DefensiveTactic", _local(t)),
                       source="mitre-d3fend")
            elif t in artifacts and prop not in NOT_ARTIFACT_RELATIONS:
                g.edge(("DefensiveTechnique", did), "ACTS_ON", ("DigitalArtifact", _local(t)),
                       source="mitre-d3fend", relation=_local(prop))
                acts_on[i].add(t)
    touches: dict[str, set[str]] = defaultdict(set)
    for i, tid in offensive.items():
        for prop, t in rels.get(i, []):
            if t in artifacts and prop not in NOT_ARTIFACT_RELATIONS:
                g.edge(("Technique", tid), "INTERACTS_WITH", ("DigitalArtifact", _local(t)),
                       source="mitre-d3fend", relation=_local(prop))
                touches[i].add(t)
    # COUNTERS: offensive artifact == defensive artifact, or a subclass of it
    sub = {a: below(a) for a in set().union(*acts_on.values())} if acts_on else {}
    for d, ad in acts_on.items():
        for o, ao in touches.items():
            for a_def in sorted(ad):   # sorted: a set iterates in a different order each run
                hit = next((a for a in sorted(ao) if a in sub[a_def]), None)
                if hit:
                    g.edge(("DefensiveTechnique", nid[d]), "COUNTERS", ("Technique", offensive[o]),
                           source="mitre-d3fend", via_artifact=_local(a_def), via_offensive_artifact=_local(hit))
                    break
    # NIST SP 800-53 Rev 5 controls -> defensive techniques, with D3FEND's relation name
    mapped = 0
    for i, o in by.items():
        if not i.startswith("d3f:NIST_SP_800-53_R5_"):
            continue
        cid = _oscal_id(o.get("rdfs:label", ""))
        if not cid:
            continue
        for prop, t in rels.get(i, []):
            if t in defs:
                g.edge(("SecurityControl", cid), "IMPLEMENTED_BY", ("DefensiveTechnique", nid[t]),
                       source="mitre-d3fend", mapping=_local(prop))
                mapped += 1
    version = json.loads(version_path.read_text()) if version_path and version_path.exists() else {}
    return {"version": version.get("version"), "date": version.get("release_date"),
            "defensive_techniques": len(defs), "shared_ids": sum(1 for v in shared.values() if v > 1), "artifacts": len(artifacts),
            "attack_techniques_with_artifacts": len(touches), "control_links": mapped}
