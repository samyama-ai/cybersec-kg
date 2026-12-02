"""SigmaHQ detection rules (the repository zip) -> DetectionRule, DETECTS, DETECTS_VULN.

Reads the rule folders SigmaHQ publishes as rules (`rules`,
`rules-emerging-threats`, `rules-threat-hunting`, `rules-compliance`) and
`deprecated`, whose rules stay with status "deprecated" (schema convention
C4). Skipped: regression test data, `unsupported` and `rules-placeholder`.

Rules are under the Detection Rule License 1.1, which asks that each rule
keep its author; `author` and `license` are carried on every node.
Links come from the rule's tags: `attack.t1059.001` -> DETECTS the technique,
`cve.2021-44228` -> DETECTS_VULN the CVE. Tactic tags (`attack.execution`)
name no technique and are not linked.
"""
from __future__ import annotations

import re
import zipfile
from pathlib import Path

import yaml

from ..model import Graph

RULE_FOLDERS = {"rules", "rules-emerging-threats", "rules-threat-hunting", "rules-compliance", "deprecated"}
TECH = re.compile(r"^attack\.t(\d{4})(?:\.(\d{3}))?$", re.I)
CVE = re.compile(r"^cve\.(\d{4})[-.](\d{4,7})$", re.I)


def load_sigma(g: Graph, path: Path) -> dict:
    z = zipfile.ZipFile(path)
    rules = skipped = 0
    for name in z.namelist():
        parts = name.split("/")
        if not name.endswith((".yml", ".yaml")) or len(parts) < 3 or parts[1] not in RULE_FOLDERS:
            continue
        try:
            d = yaml.safe_load(z.read(name))
        except yaml.YAMLError:
            skipped += 1
            continue
        if not isinstance(d, dict) or not d.get("id") or not d.get("title"):
            skipped += 1
            continue
        rid, ls = str(d["id"]), d.get("logsource") or {}
        status = "deprecated" if parts[1] == "deprecated" else d.get("status")
        g.node("DetectionRule", rid, title=d["title"], description=d.get("description"), status=status,
               level=d.get("level"), logsource_product=ls.get("product"), logsource_category=ls.get("category"),
               logsource_service=ls.get("service"), author=d.get("author"), license="DRL-1.1",
               date=str(d["date"]) if d.get("date") else None,
               modified=str(d["modified"]) if d.get("modified") else None,
               collection=parts[1], path="/".join(parts[1:]), source="sigmahq")
        rules += 1
        for tag in d.get("tags") or []:
            tag = str(tag).strip()
            if m := TECH.match(tag):
                tid = f"T{m[1]}" + (f".{m[2]}" if m[2] else "")
                g.edge(("DetectionRule", rid), "DETECTS", ("Technique", tid), source="sigmahq")
            elif m := CVE.match(tag):
                g.edge(("DetectionRule", rid), "DETECTS_VULN", ("CVE", f"CVE-{m[1]}-{m[2]}"), source="sigmahq")
    return {"rules": rules, "skipped": skipped}
