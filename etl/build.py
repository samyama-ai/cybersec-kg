"""Build step: raw/ -> build/nodes.jsonl + build/edges.jsonl + build/summary.json.

    python -m etl.build

Reads only raw/ and raw/manifest.json (written by etl.download_data), never the
network. One (:Source) node per fetched source carries the release version,
retrieval time and SHA-256 of what was read.
"""
from __future__ import annotations

import json
import os
import sys
from collections import Counter
from pathlib import Path

from . import twin
from .model import Graph
from .sources import csf, ctid, d3fend, exploitability, mitre, nist, nvd, osv, research, sigma
from .vocabularies import add_vocabularies

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw"
BUILD = Path(os.environ.get("CYBERSEC_BUILD_DIR") or ROOT / "build")   # CYBERSEC_BUILD_DIR picks another output folder

LICENSES = {
    "mitre-cwe": ("MITRE Common Weakness Enumeration", "MITRE Royalty-Free License"),
    "mitre-capec": ("MITRE CAPEC", "MITRE Royalty-Free License"),
    "mitre-attack": ("MITRE ATT&CK (STIX 2.1)", "MITRE Royalty-Free License"),
    "cisa-kev": ("CISA Known Exploited Vulnerabilities", "US Public Domain / CC0-1.0"),
    "first-epss": ("FIRST EPSS", "Open data, FIRST.org attribution"),
    "nvd": ("NIST National Vulnerability Database (JSON 2.0)", "US Public Domain"),
    "nist-oscal": ("NIST SP 800-53 Rev 5 (OSCAL)", "US Public Domain"),
    "mitre-d3fend": ("MITRE D3FEND", "MIT (dcterms:license in the d3fend.json ontology header)"),
    "sigmahq": ("SigmaHQ detection rules", "Detection Rule License 1.1"),
    "osv": ("OSV.dev open source vulnerabilities", "CC-BY-4.0"),
    "opensecops-twin": ("OpenSecOps-Twin (synthetic, deterministic)", "Apache-2.0"),
    "ctid-mappings": ("CTID Mappings Explorer: KEV and NIST SP 800-53 to ATT&CK", "Apache-2.0"),
    "nist-cprt": ("NIST CSF 2.0 Reference Tool export: informative references", "US Public Domain"),
    "openalex": ("OpenAlex works: metadata of the papers that mention a registry entry", "CC0-1.0"),
    "research-kit-linker": ("samyama-research-kit registry linker: which papers mention which CWE, CAPEC, "
                            "ATT&CK technique or CVE", "Apache-2.0"),
}


# Sources a build can go without; every other source is always read
OPTIONAL = ("nvd", "ctid-mappings", "nist-cprt", "openalex", "research-kit-linker")


def report_of(sid: str, meta: dict) -> dict | None:
    """What a source's reader reported, or None if this build did not read it.

    The Reference Tool export (nist-cprt) has no meta entry of its own: its report is the `references`
    part of the CSF 2.0 entry, present only when the export was read. The research layer's two sources
    (openalex, research-kit-linker) share one report, made when data/research/ was read.
    """
    if sid == "nist-cprt":
        return (meta.get("nist-csf") or {}).get("references")
    if sid == "openalex":
        return meta.get("research-kit-linker")
    return meta.get(sid)


def unread_sources(meta: dict) -> set[str]:
    """The optional sources this build did not read; they get no Source node."""
    return {sid for sid in OPTIONAL if report_of(sid, meta) is None}


def _ctid_version(f: dict) -> str:
    """'kev 07/28/2025 on ATT&CK 16.1'; a part the file record lacks is left out, never printed as None."""
    text = " ".join(str(f[k]) for k in ("framework", "framework_version") if f.get(k))
    return f"{text} on ATT&CK {f['attack_version']}".strip() if f.get("attack_version") else text


def version_of(sid: str, meta: dict, manifest: dict) -> str | None:
    """A short version string for a source: its release where it has one, else the retrieval date.

    None, never "", when there is nothing to say (a source not loaded, a manifest entry without a date).
    """
    m = report_of(sid, meta) or {}
    if sid == "mitre-attack":
        return ", ".join(f"{k.split('-')[0]} {v}" for k, v in sorted(m.items()) if isinstance(v, str)) or None
    if sid == "ctid-mappings":
        return "; ".join(filter(None, (_ctid_version(f) for f in (m.get("files") or {}).values()))) or None
    if sid in ("openalex", "research-kit-linker"):
        r = meta.get("research-kit-linker") or {}
        return f"research run {r.get('run')}, linker {r.get('linker_commit')}" if r else None
    if sid == "opensecops-twin":
        return f"seed {m['seed']}" if m.get("seed") is not None else None
    if m.get("version"):
        return str(m["version"])
    dates = [f["retrieved_at"][:10] for f in (manifest.get(sid) or {}).values() if f.get("retrieved_at")]
    return f"retrieved {min(dates)}" if dates else None


def skip_research() -> bool:
    """CYBERSEC_SKIP_RESEARCH set to anything but empty, 0, false or no."""
    return os.environ.get("CYBERSEC_SKIP_RESEARCH", "").strip().lower() not in ("", "0", "false", "no")


def add_research(g: Graph, meta: dict, research_dir: Path) -> None:
    """The research layer, committed under data/research/ (exported from a research-kit run), not downloaded
    into raw/: so it is read from `research_dir`, not from `raw`. Left out, with a warning, when
    CYBERSEC_SKIP_RESEARCH is set or the directory has no meta.json."""
    if skip_research():
        print("warning: CYBERSEC_SKIP_RESEARCH is set: research layer left out", file=sys.stderr)
    elif not (research_dir / "meta.json").exists():
        print(f"warning: {research_dir / 'meta.json'} not found: research layer left out", file=sys.stderr)
    else:
        meta["research-kit-linker"] = research.load_research(g, research_dir)


def source_versions(meta: dict, manifest: dict) -> dict[str, tuple[str | None, str | None]]:
    """Every source this build read, in LICENSES order, with its version in the two forms the graph records.

    `(report, short)`: the reader's report as JSON (`Source.version`) and `version_of` (`Vocabulary.version`).
    An optional source that was not read has no entry, so neither node claims a version for it.
    """
    unread = unread_sources(meta)
    out = {}
    for sid in LICENSES:
        if sid not in unread:
            report = report_of(sid, meta)
            out[sid] = (None if report is None else json.dumps(report, sort_keys=True), version_of(sid, meta, manifest))
    return out


def build(raw: Path = RAW, research_dir: Path = research.DATA) -> tuple[Graph, dict]:
    g = Graph()
    meta = {
        "mitre-cwe": mitre.load_cwe(g, raw / "mitre-cwe" / "cwec_latest.xml.zip"),
        "mitre-capec": mitre.load_capec(g, raw / "mitre-capec" / "capec_latest.xml"),
        "mitre-attack": mitre.load_attack(g, sorted((raw / "mitre-attack").glob("*-attack.json"))),
    }
    # NVD before KEV, so a CVE's record and `source` come from NVD and KEV adds its fields
    nvd_files = [] if os.environ.get("CYBERSEC_SKIP_NVD") else sorted((raw / "nvd").glob("nvdcve-2.0-*.json.gz"))
    if nvd_files:
        meta["nvd"] = nvd.load_nvd(g, nvd_files)
    meta["cisa-kev"] = exploitability.load_kev(g, raw / "cisa-kev" / "known_exploited_vulnerabilities.json")
    meta["first-epss"] = exploitability.load_epss(g, raw / "first-epss" / "epss_scores-current.csv.gz")
    meta["nist-oscal"] = nist.load_nist(g, raw / "nist-oscal")
    # CSF 2.0: the tree from nist-oscal, the SP 800-53 references from nist-cprt. Its counts sit in
    # summary.json under "nist-csf", which is not a Source id: the nist-cprt Source node records only
    # its file, URL and digest
    if (raw / "nist-oscal" / "NIST_CSF_v2.0_catalog.json").exists():
        meta["nist-csf"] = csf.load_csf(g, raw / "nist-oscal", raw / "nist-cprt")
    else:
        print("warning: nist-oscal/NIST_CSF_v2.0_catalog.json not found: NIST CSF 2.0 left out", file=sys.stderr)
    meta["osv"] = osv.load_osv(g, sorted((raw / "osv").glob("*.zip")))
    meta["opensecops-twin"] = twin.build_twin(g)
    meta["sigmahq"] = sigma.load_sigma(g, raw / "sigmahq" / "sigma-master.zip")
    meta["mitre-d3fend"] = d3fend.load_d3fend(g, raw / "mitre-d3fend" / "d3fend.json",
                                              raw / "mitre-d3fend" / "version.json")
    if (raw / "ctid-mappings").is_dir():
        meta["ctid-mappings"] = ctid.load_ctid(g, raw / "ctid-mappings")
    else:   # optional layer: say so rather than build without it unnoticed
        print(f"warning: {raw / 'ctid-mappings'} is missing, so the CTID KEV and NIST-to-ATT&CK mappings are "
              "not in this build (run etl.download_data)", file=sys.stderr)
    add_research(g, meta, research_dir)
    manifest = json.loads((raw / "manifest.json").read_text())
    versions = source_versions(meta, manifest)
    for sid, (report, _) in versions.items():
        name, lic = LICENSES[sid]
        files = manifest.get(sid, {})
        g.node("Source", sid, name=name, license=lic, verdict="redistributable", version=report,
               retrieved_at=min((f["retrieved_at"] for f in files.values()), default=None),
               sha256=[f["sha256"] for _, f in sorted(files.items())], uri=[f["url"] for _, f in sorted(files.items())])
    # KEV (and later NVD) cite some CWE ids that CWE 5.0 files as groupings, not
    # weaknesses: point those edges at the grouping, and mark them so
    kind = getattr(g, "cwe_kind", {})
    for key in [k for k in g.edges if k[2] == "HAS_WEAKNESS" and k[3] == "CWE" and not g.has("CWE", k[4])]:
        if kind.get(key[4]) == "CWEGrouping":
            props = g.edges.pop(key)
            props["target_is_grouping"] = True
            g.edges[(key[0], key[1], "HAS_WEAKNESS", "CWEGrouping", key[4])] = props
    # an edge whose endpoint no registry defines (a CAPEC that names a retired CWE id,
    # an ATT&CK id CAPEC still cites) is kept out of the graph but counted
    dangling = Counter()
    for key in list(g.edges):
        sl, si, rel, dl, di = key
        if not g.has(sl, si) or not g.has(dl, di):
            dangling[f"{sl}-[{rel}]->{dl}"] += 1
            g.dangling = getattr(g, "dangling", [])
            g.dangling.append({"src": [sl, si], "rel": rel, "dst": [dl, di], "props": g.edges.pop(key)})
    # the hierarchy index needs CHILD_OF to be acyclic; fail the build, not the load
    parents = {}
    for (sl, si, rel, dl, di) in g.edges:
        if rel == "CHILD_OF":
            parents.setdefault((sl, si), []).append((dl, di))
    state: dict = {}
    for start in parents:
        stack = [(start, iter(parents.get(start, [])))]
        state[start] = 1
        while stack:
            node, it = stack[-1]
            nxt = next(it, None)
            if nxt is None:
                state[node] = 2
                stack.pop()
            elif state.get(nxt) == 1:
                raise SystemExit(f"CHILD_OF cycle through {nxt} (reached from {node})")
            elif nxt not in state:
                state[nxt] = 1
                stack.append((nxt, iter(parents.get(nxt, []))))
    # CSF 2.0 is read from nist-oscal but has its own catalog and version (1.2.1, not SP 800-53's 5.2.0);
    # with no CSF catalog there is no CSF vocabulary
    csf_tree = (meta.get("nist-csf") or {}).get("tree")
    meta["vocabularies"] = add_vocabularies(
        g, {sid: short for sid, (_, short) in versions.items()},
        own_versions={"nist-csf-2": csf_tree.get("version")} if csf_tree else {},
        not_loaded=set() if csf_tree else {"nist-csf-2"})
    labels = Counter(l for l, _ in g.nodes)
    for key, extra in g.extra_labels.items():
        labels.update(extra)
    summary = {"sources": meta, "nodes": dict(sorted(labels.items())),
               "edges": dict(sorted(Counter(k[2] for k in g.edges).items())),
               "dangling_edges_dropped": dict(sorted(dangling.items()))}
    return g, summary


def main() -> int:
    g, summary = build()
    g.write(BUILD)
    (BUILD / "dangling.jsonl").write_text("".join(json.dumps(d, sort_keys=True) + "\n"
                                                  for d in getattr(g, "dangling", [])))
    (BUILD / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
