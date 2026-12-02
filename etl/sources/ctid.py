"""Center for Threat-Informed Defense, Mappings Explorer (Apache-2.0).

Two hand-made mappings onto ATT&CK, both written against ATT&CK 16.1:

- KEV -> ATT&CK: for an actively exploited CVE, the technique used to exploit
  it (`exploitation_technique`) and the techniques its exploitation enables
  (`primary_impact`, `secondary_impact`), with a capability group such as
  `code_execution`. Loaded as CVE-[:MAPS_TO_TECHNIQUE]->Technique; one edge per
  CVE and technique, carrying every mapping type CTID gives that pair.
- NIST SP 800-53 Rev 5 -> ATT&CK: the controls that mitigate each technique.
  Loaded as SecurityControl-[:MITIGATES]->Technique. Mappings CTID marks
  `non_mappable` are counted, not loaded.

Each edge records the ATT&CK version of every file that maps its pair (a
string, the versions joined with ", "; today always "16.1").
The build reads a later ATT&CK: an edge whose technique id is not there is
dropped and counted in summary.json `dangling_edges_dropped`; a technique
revoked since keeps its `status`, and the edge points at it.

The counts in the returned stats (which the build writes into the `Source`
node's `version`) are mapping rows, not edges: `kev_mappings` and
`control_mappings` count each `complete` row, so a (control, technique) pair
CTID lists twice counts twice but is one MITIGATES edge (`Graph.edge` merges
repeats); summary.json's edge counts are the edges.

Anything this reader does not know (a status other than `complete` or
`non_mappable`, a framework other than `kev` or `nist_800_53`, a framework or
ATT&CK version other than the ones in `FRAMEWORK_VERSIONS` and
`ATTACK_VERSION`, a mapping type the framework does not use, an ATT&CK id
that is not a technique id, a capability id that is not a CVE or a control id
it can parse) stops the build instead of being skipped, and so does a folder
with no mapping files. Every file is read and checked before the first edge is
written, so a bad file leaves the graph as it was.

`FRAMEWORK_VERSIONS` and `ATTACK_VERSION` are the one place the mapping
versions are named; etl.download_data builds its URLs from them.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path

from ..model import Graph

SOURCE = "ctid-mappings"
FRAMEWORKS = ("kev", "nist_800_53")
MAPPING_TYPES = {"kev": {"exploitation_technique", "primary_impact", "secondary_impact"},
                 "nist_800_53": {"mitigates"}}
CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")
TECHNIQUE_ID = re.compile(r"T[0-9]{4}(\.[0-9]{3})?")
ATTACK_VERSION = "16.1"                                     # the ATT&CK release both mappings were written against
FRAMEWORK_VERSIONS = {"kev": "07/28/2025", "nist_800_53": "rev5"}   # as each file's metadata names it


def file_stem(framework: str) -> str:
    """The name CTID gives a mapping version: 'kev-07.28.2025', 'nist_800_53-rev5'."""
    return f"{framework}-{FRAMEWORK_VERSIONS[framework].replace('/', '.')}"


def control_id(label: str) -> str | None:
    """'AC-02' -> 'ac-2', 'AC-17(08)' -> 'ac-17.8' (the OSCAL ids the NIST reader uses)."""
    m = re.fullmatch(r"([A-Z]{2})-0*(\d+)(?:\(0*(\d+)\))?", (label or "").strip())
    return None if not m else f"{m[1].lower()}-{m[2]}" + (f".{m[3]}" if m[3] else "")


def _read(f: Path, stats: dict, kev: dict, controls: dict) -> None:
    """Check one mapping file and add its pairs to `kev` / `controls`; nothing is written to the graph."""
    d = json.loads(f.read_text(encoding="utf-8"))
    meta = d["metadata"]
    framework = meta["mapping_framework"]
    if framework not in FRAMEWORKS:
        raise ValueError(f"{f.name}: mapping framework {framework!r} is not one this reader loads {FRAMEWORKS}")
    if meta.get("mapping_framework_version") != FRAMEWORK_VERSIONS[framework]:
        raise ValueError(f"{f.name}: {framework} version {meta.get('mapping_framework_version')!r} is not "
                         f"{FRAMEWORK_VERSIONS[framework]!r}, the one this reader and etl.download_data name")
    attack = meta.get("attack_version")
    if attack != ATTACK_VERSION:
        raise ValueError(f"{f.name}: written against ATT&CK {attack!r}, not {ATTACK_VERSION!r}")
    stats["files"][f.name] = {"framework": framework, "framework_version": meta["mapping_framework_version"],
                              "attack_version": attack, "last_update": meta["last_update"]}
    for o in d["mapping_objects"]:
        status = o.get("status")
        if status == "non_mappable":
            stats["non_mappable"] += 1
            continue
        if status != "complete":
            raise ValueError(f"{f.name}: mapping status {status!r} is neither 'complete' nor 'non_mappable'")
        tid = o.get("attack_object_id")
        if not isinstance(tid, str) or not TECHNIQUE_ID.fullmatch(tid):
            raise ValueError(f"{f.name}: {tid!r} is not an ATT&CK technique id")
        if o.get("mapping_type") not in MAPPING_TYPES[framework]:
            raise ValueError(f"{f.name}: mapping type {o.get('mapping_type')!r} is not one {framework} uses "
                             f"{sorted(MAPPING_TYPES[framework])}")
        cap = o.get("capability_id")
        if framework == "kev":
            if not isinstance(cap, str) or not CVE_ID.fullmatch(cap):
                raise ValueError(f"{f.name}: {cap!r} is not a CVE id")
            p = kev[(cap, tid)]
            p["types"].add(o["mapping_type"])
            if o.get("capability_group"):
                p["groups"].add(o["capability_group"])
            stats["kev_mappings"] += 1
        else:
            cid = control_id(cap) if isinstance(cap, str) else None
            if not cid:
                raise ValueError(f"{f.name}: cannot read control id {cap!r}")
            p = controls[(cid, tid)]
            stats["control_mappings"] += 1
        p["attack"].add(attack)


def load_ctid(g: Graph, folder: Path) -> dict:
    stats = {"kev_mappings": 0, "kev_cves": 0, "control_mappings": 0, "non_mappable": 0, "files": {}}
    kev: dict[tuple[str, str], dict] = defaultdict(lambda: {"types": set(), "groups": set(), "attack": set()})
    controls: dict[tuple[str, str], dict] = defaultdict(lambda: {"attack": set()})
    files = sorted(folder.glob("*.json"))
    if not files:
        raise ValueError(f"{folder}: no CTID mapping files (*.json); run etl.download_data, or remove the folder")
    for f in files:
        _read(f, stats, kev, controls)
    # both edge types record the ATT&CK versions of every file that maps the pair, joined with ", "
    for (cid, tid), p in sorted(controls.items()):
        g.edge(("SecurityControl", cid), "MITIGATES", ("Technique", tid), source=SOURCE,
               attack_version=", ".join(sorted(p["attack"])))
    for (cve, tid), p in sorted(kev.items()):
        g.edge(("CVE", cve), "MAPS_TO_TECHNIQUE", ("Technique", tid), source=SOURCE,
               mapping_types=sorted(p["types"]), capability_groups=sorted(p["groups"]),
               attack_version=", ".join(sorted(p["attack"])))
    stats["kev_cves"] = len({c for c, _ in kev})
    return stats
