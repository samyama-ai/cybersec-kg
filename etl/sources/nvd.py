"""NIST NVD JSON 2.0 yearly feeds -> CVE, Vendor, Product, HAS_WEAKNESS, AFFECTS_PRODUCT.

Rejected CVEs are kept with status "Rejected" (schema convention C4). CVSS
scores keep NVD's own ("Primary") metric when there is one, otherwise the
first secondary (CNA) metric. Each CWE assignment keeps who made it and
whether it is Primary or Secondary.
"""
from __future__ import annotations

import gzip
import json
from pathlib import Path

from ..model import Graph


def _cvss(metrics: dict, key: str) -> tuple:
    rows = metrics.get(key) or []
    row = next((m for m in rows if m.get("type") == "Primary"), rows[0] if rows else None)
    if not row:
        return None, None, None
    d = row.get("cvssData", {})
    return d.get("baseScore"), d.get("vectorString"), d.get("baseSeverity") or row.get("baseSeverity")


def _cpe_parts(criteria: str) -> tuple[str, str, str] | None:
    # cpe:2.3:part:vendor:product:version:...
    p = criteria.split(":")
    return (p[2], p[3], p[4]) if len(p) > 4 and p[3] not in ("*", "-") and p[4] not in ("*", "-") else None


def _span(cm: dict) -> str:
    """One CPE match as compact text: '2.5.10', '[2.0, 2.5.13)', '(1.0, *]', or '*' (all versions)."""
    lo = cm.get("versionStartIncluding") or cm.get("versionStartExcluding")
    hi = cm.get("versionEndIncluding") or cm.get("versionEndExcluding")
    if lo or hi:
        return ("[" if cm.get("versionStartIncluding") else "(") + f"{lo or '*'}, {hi or '*'}" + \
               ("]" if cm.get("versionEndIncluding") or not hi else ")")
    parts = (cm.get("criteria") or "").split(":")
    return parts[5] if len(parts) > 5 and parts[5] not in ("-", "") else "*"


def load_nvd(g: Graph, paths: list[Path]) -> dict:
    total = 0
    for path in paths:
        with gzip.open(path, "rt") as f:
            doc = json.load(f)
        for item in doc.get("vulnerabilities", []):
            c = item["cve"]
            cid = c["id"]
            total += 1
            m = c.get("metrics", {})
            s31, v31, sev31 = _cvss(m, "cvssMetricV31")
            if s31 is None:
                s31, v31, sev31 = _cvss(m, "cvssMetricV30")
            s40, v40, sev40 = _cvss(m, "cvssMetricV40")
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), None)
            g.node("CVE", cid, description=desc, published=c.get("published"), last_modified=c.get("lastModified"),
                   status=c.get("vulnStatus"), cvss_v31_score=s31, cvss_v31_vector=v31, cvss_v31_severity=sev31,
                   cvss_v40_score=s40, cvss_v40_vector=v40, cvss_v40_severity=sev40, source="nvd")
            g.nodes[("CVE", cid)].setdefault("in_kev", False)
            for w in c.get("weaknesses", []):
                for d in w.get("description", []):
                    val = d.get("value", "")
                    if val.startswith(("CWE-", "NVD-CWE-")):
                        g.edge(("CVE", cid), "HAS_WEAKNESS", ("CWE", val), source="nvd",
                               asserted_by=w.get("source"), mapping=w.get("type"))
            ranges: dict[str, list[dict]] = {}
            for conf in c.get("configurations", []):
                for node in conf.get("nodes", []):
                    for cm in node.get("cpeMatch", []):
                        parts = _cpe_parts(cm.get("criteria", ""))
                        if not parts:
                            continue
                        part, vendor, product = parts
                        pid = f"{vendor}:{product}"
                        g.node("Vendor", vendor, name=vendor, source="nvd")
                        g.node("Product", pid, name=product, vendor=vendor, part=part, source="nvd")
                        g.edge(("Product", pid), "MADE_BY", ("Vendor", vendor), source="nvd")
                        ranges.setdefault(pid, []).append((_span(cm), bool(cm.get("vulnerable"))))
            # one edge per (CVE, product), every CPE range kept as JSON text
            for pid, rs in ranges.items():
                spans = sorted({sp for sp, vul in rs if vul})
                g.edge(("CVE", cid), "AFFECTS_PRODUCT", ("Product", pid), source="nvd",
                       vulnerable=any(vul for _, vul in rs), versions="; ".join(spans) or None)
    return {"cves": total, "files": len(paths)}
