"""OSV.dev ecosystem dumps (one all.zip per ecosystem) -> the supply-chain layer.

Per record: an Advisory node (GHSA-, PYSEC-, RUSTSEC-, GO-, MAL-...), and for
each affected package a Package node (id = purl without version), an
AFFECTED_BY edge carrying the OSV ranges as JSON text, FIXED_IN edges to the
release that fixes it, ALIASES edges to CVE ids, and HAS_WEAKNESS edges from
GitHub's CWE ids.

`kind` on an Advisory is "malicious-package" for MAL- records (a package
published to attack its users) and "vulnerability" otherwise. Withdrawn
advisories stay with status "withdrawn" (schema convention C4). Enumerated
`versions` lists are stored only when a record has no range.
"""
from __future__ import annotations

import json
import zipfile
from pathlib import Path

from ..model import Graph

PURL_TYPE = {"PyPI": "pypi", "crates.io": "cargo", "npm": "npm", "Maven": "maven", "Go": "golang"}


def purl(ecosystem: str, name: str, given: str | None) -> str | None:
    if given:
        return given.split("@")[0]
    t = PURL_TYPE.get(ecosystem)
    if not t:
        return None
    if t == "maven" and ":" in name:
        name = name.replace(":", "/", 1)
    return f"pkg:{t}/{name}"


def load_osv(g: Graph, paths: list[Path]) -> dict:
    stats = {"records": 0, "malicious": 0, "withdrawn": 0}
    for path in paths:
        z = zipfile.ZipFile(path)
        for name in z.namelist():
            if not name.endswith(".json"):
                continue
            d = json.loads(z.read(name))
            aid = d["id"]
            stats["records"] += 1
            kind = "malicious-package" if aid.startswith("MAL-") else "vulnerability"
            stats["malicious"] += kind == "malicious-package"
            stats["withdrawn"] += bool(d.get("withdrawn"))
            ds = d.get("database_specific") or {}
            sev = next((s.get("score") for s in d.get("severity") or [] if str(s.get("type", "")).startswith("CVSS")), None)
            # `details` stays in raw/ (often long, and boilerplate for MAL- reports); the summary is kept
            g.node("Advisory", aid, summary=d.get("summary") or (d.get("details") or "")[:200] or None,
                   published=d.get("published"), modified=d.get("modified"), withdrawn=d.get("withdrawn"),
                   status="withdrawn" if d.get("withdrawn") else "active", kind=kind, severity_cvss=sev,
                   severity_label=ds.get("severity"), source="osv")
            for alias in d.get("aliases") or []:
                if alias.startswith("CVE-"):
                    g.edge(("Advisory", aid), "ALIASES", ("CVE", alias), source="osv")
            for cwe in ds.get("cwe_ids") or []:
                g.edge(("Advisory", aid), "HAS_WEAKNESS", ("CWE", cwe), source="osv", asserted_by="osv")
            for aff in d.get("affected") or []:
                pkg = aff.get("package") or {}
                eco, pname = pkg.get("ecosystem"), pkg.get("name")
                pid = purl(eco, pname, pkg.get("purl")) if eco and pname else None
                if not pid:
                    continue
                g.node("Ecosystem", eco, name=eco, source="osv")
                g.node("Package", pid, name=pname, ecosystem=eco, source="osv")
                g.edge(("Package", pid), "IN_ECOSYSTEM", ("Ecosystem", eco), source="osv")
                ranges = [r for r in aff.get("ranges") or [] if r.get("type") in ("ECOSYSTEM", "SEMVER")]
                ev = [e for r in ranges for e in r.get("events", [])]
                g.edge(("Package", pid), "AFFECTED_BY", ("Advisory", aid), source="osv",
                       ranges=json.dumps(ranges) if ranges else None,
                       introduced=[e["introduced"] for e in ev if "introduced" in e] or None,
                       fixed=[e["fixed"] for e in ev if "fixed" in e] or None,
                       last_affected=[e["last_affected"] for e in ev if "last_affected" in e] or None,
                       # exact version lists are kept only when there is no range (14,843
                       # npm MAL- entries have nothing else); otherwise the range says it
                       versions=None if ranges else (aff.get("versions") or None),
                       all_versions=not ranges and not aff.get("versions"))
                for e in ev:
                    if "fixed" in e:
                        rid = f"{pid}@{e['fixed']}"
                        g.node("PackageRelease", rid, package=pid, version=e["fixed"], source="osv")
                        g.edge(("PackageRelease", rid), "RELEASE_OF", ("Package", pid), source="osv")
                        g.edge(("Advisory", aid), "FIXED_IN", ("PackageRelease", rid), source="osv")
    return stats
