"""NIST SP 800-53 Rev 5 (OSCAL JSON) -> ControlFamily, SecurityControl, baselines.

Control ids are OSCAL's own (ac-2, ac-2.1). Withdrawn controls stay, with
status "withdrawn" (schema convention C4). The LOW / MODERATE / HIGH resolved
baseline catalogs set baseline_low / _moderate / _high on each control.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..model import Graph


def _prop(c: dict, name: str) -> str | None:
    return next((p.get("value") for p in c.get("props", []) if p.get("name") == name), None)


def _walk(controls: list[dict]):
    for c in controls:
        yield c, None
        for e in c.get("controls", []):
            yield e, c["id"]
            for sub, parent in _walk(e.get("controls", [])):
                yield sub, parent or e["id"]


def _ids(catalog: dict) -> set[str]:
    out = set()
    for grp in catalog.get("groups", []):
        for c, _ in _walk(grp.get("controls", [])):
            out.add(c["id"])
    return out


def load_nist(g: Graph, raw: Path) -> dict:
    cat = json.loads((raw / "NIST_SP-800-53_rev5_catalog.json").read_text())["catalog"]
    baselines = {}
    for b in ("LOW", "MODERATE", "HIGH"):
        p = raw / f"NIST_SP-800-53_rev5_{b}-baseline-resolved-profile_catalog.json"
        baselines[b.lower()] = _ids(json.loads(p.read_text())["catalog"]) if p.exists() else set()
    n = 0
    for grp in cat.get("groups", []):
        fam = grp["id"]
        g.node("ControlFamily", fam, name=grp.get("title"), source="nist-oscal")
        for c, parent in _walk(grp.get("controls", [])):
            n += 1
            cid = c["id"]
            g.node("SecurityControl", cid, title=c.get("title"), label=_prop(c, "label"), family=fam,
                   is_enhancement=parent is not None, status=_prop(c, "status") or "active",
                   baseline_low=cid in baselines["low"], baseline_moderate=cid in baselines["moderate"],
                   baseline_high=cid in baselines["high"], source="nist-oscal")
            g.edge(("SecurityControl", cid), "IN_FAMILY", ("ControlFamily", fam), source="nist-oscal")
            if parent:
                g.edge(("SecurityControl", cid), "CHILD_OF", ("SecurityControl", parent), source="nist-oscal")
    meta = cat.get("metadata", {})
    return {"version": meta.get("version"), "date": meta.get("last-modified"), "controls": n,
            "baseline_sizes": {k: len(v) for k, v in baselines.items()}}
