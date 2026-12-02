"""The standards layer: the vocabularies themselves, as nodes (layer 1 of the graph stack).

Every vocabulary the build reads becomes a `Vocabulary` node, keyed by its id in
the samyama-ontologies catalog (domain `security`), with its kind, publisher,
licence, the version this build read, and the graph labels it defines. It is
linked to the `Source` it was read from (`READ_FROM`). `version` is the version
of that Source, so a vocabulary carried inside another source's files (CVE ids,
CPE names and CVSS inside NVD; STIX inside ATT&CK; purl inside OSV) shows the
version of the file it came in, not a version of its own. The exception is a
vocabulary the build passes a version of its own (`own_versions`): CSF 2.0 is
read from nist-oscal, but from its own catalog, whose version is not SP 800-53's.
A vocabulary the build did not load (`not_loaded`) gets no node and no links.

Each published link between two vocabularies becomes a `LINKS_TO` edge between
their nodes: who asserts it, the relationship it becomes in this graph, and how
much of it holds, counted from this build's own edges (how many edges, and how
many nodes on each side take part out of how many there are). So "how complete
is the link from CVE to ATT&CK, and who says so" is a query, not a document.

`from_total` and `to_total` count every node of the label, not the part of it
the link is about: the KEV -> ATT&CK link's `from_total` is all CVEs, not the
CVEs in KEV. A sub-technique is a `Technique` node (with `SubTechnique` as a
second label), so edges to sub-techniques are counted under `Technique`.
`asserted_by_vocabularies` names vocabularies (ids above); the edge-source set
names the `source` an edge carries (Source ids), which is why `cwe` asserts
what `mitre-cwe` edges carry.

The catalog entries are mirrored here by hand (samyama-ontologies is a private
repository a public build cannot read); `tests/test_vocabularies.py` checks
that every label in the graph is defined by some vocabulary.
"""
from __future__ import annotations

from collections import defaultdict

from .model import Graph

# ours, not entries of the samyama-ontologies catalog
NOT_IN_CATALOG = {"research-kit-links"}

# id (samyama-ontologies), name, kind, publisher, licence, Source id read from, labels it defines
VOCABULARIES = [
    ("cve", "CVE identifiers", "coding-system", "MITRE / CVE Program", "public", "nvd", ["CVE"]),
    ("nvd", "NIST National Vulnerability Database", "dataset", "NIST", "US public domain", "nvd",
     ["CVE", "Product", "Vendor"]),
    ("cpe", "CPE 2.3 platform names", "coding-system", "NIST", "US public domain", "nvd", ["Product", "Vendor"]),
    ("cvss", "CVSS 3.1 and 4.0", "standard", "FIRST", "FIRST terms", "nvd", []),
    ("cisa-kev", "CISA Known Exploited Vulnerabilities", "dataset", "CISA", "US public domain / CC0", "cisa-kev", []),
    ("first-epss", "FIRST EPSS", "dataset", "FIRST", "free to use with attribution", "first-epss", []),
    ("cwe", "Common Weakness Enumeration", "taxonomy", "MITRE", "MITRE terms of use", "mitre-cwe",
     ["CWE", "CWEGrouping", "CWEView"]),
    ("capec", "Common Attack Pattern Enumeration and Classification", "taxonomy", "MITRE", "MITRE terms of use",
     "mitre-capec", ["CAPEC"]),
    ("mitre-attack", "MITRE ATT&CK", "taxonomy", "MITRE", "ATT&CK terms of use", "mitre-attack",
     ["Tactic", "Technique", "SubTechnique", "ThreatGroup", "Software", "Campaign", "Mitigation",
      "DetectionStrategy", "Analytic", "DataComponent", "DataSource"]),
    ("stix-2-1", "STIX 2.1", "standard", "OASIS", "OASIS IPR policy", "mitre-attack", []),
    ("mitre-d3fend", "MITRE D3FEND", "ontology", "MITRE", "MIT", "mitre-d3fend",
     ["DefensiveTactic", "DefensiveTechnique", "DigitalArtifact"]),
    ("nist-sp-800-53", "NIST SP 800-53 Rev 5 (OSCAL)", "standard", "NIST", "US public domain / CC0", "nist-oscal",
     ["SecurityControl", "ControlFamily"]),
    ("nist-csf-2", "NIST Cybersecurity Framework 2.0 (OSCAL; references from the CSF 2.0 Reference Tool)", "standard",
     "NIST", "US public domain / CC0", "nist-oscal", ["CSFFunction", "CSFCategory", "CSFSubcategory"]),
    ("sigmahq-rules", "SigmaHQ detection rules", "dataset", "SigmaHQ", "rules DRL 1.1; specification public domain",
     "sigmahq", ["DetectionRule"]),
    ("osv", "OSV database and schema", "dataset", "Google / OpenSSF", "data CC-BY-4.0; schema Apache-2.0", "osv",
     ["Ecosystem", "Package", "PackageRelease", "Advisory"]),
    ("purl", "Package URL", "coding-system", "package-url project", "MIT", "osv", []),
    ("ctid-mappings", "CTID Mappings Explorer (KEV and NIST SP 800-53 to ATT&CK)", "dataset",
     "MITRE Center for Threat-Informed Defense", "Apache-2.0", "ctid-mappings", []),
    ("openalex", "OpenAlex works", "dataset", "OurResearch", "CC0", "openalex", ["Paper"]),
    ("research-kit-links", "Paper mentions of registry entries (samyama-research-kit linker)", "dataset",
     "Samyama AI", "Apache-2.0", "research-kit-linker", []),
    ("opensecops-twin", "OpenSecOps-Twin (synthetic enterprise)", "dataset", "Samyama AI", "Apache-2.0",
     "opensecops-twin", ["Asset", "SecurityZone", "NetworkFlow", "SBOMComponent", "RemediationAction"]),
]

# from vocabulary, to vocabulary, who asserts it, (from label, relationship, to label), edge sources counted
LINKS = [
    ("osv", "cve", ["osv"], ("Advisory", "ALIASES", "CVE"), {"osv"}),
    ("cve", "cwe", ["nvd", "cisa-kev", "osv"], ("CVE", "HAS_WEAKNESS", "CWE"), {"nvd", "cisa-kev"}),
    ("cve", "cpe", ["nvd"], ("CVE", "AFFECTS_PRODUCT", "Product"), {"nvd"}),
    ("cwe", "capec", ["cwe", "capec"], ("CWE", "EXPLOITED_BY", "CAPEC"), {"mitre-cwe", "mitre-capec"}),
    ("capec", "mitre-attack", ["capec", "mitre-attack"], ("CAPEC", "MAPS_TO_TECHNIQUE", "Technique"),
     {"mitre-capec", "mitre-attack"}),
    ("cisa-kev", "mitre-attack", ["ctid-mappings"], ("CVE", "MAPS_TO_TECHNIQUE", "Technique"), {"ctid-mappings"}),
    ("mitre-d3fend", "mitre-attack", ["mitre-d3fend"], ("DefensiveTechnique", "COUNTERS", "Technique"),
     {"mitre-d3fend"}),
    ("sigmahq-rules", "mitre-attack", ["sigmahq-rules"], ("DetectionRule", "DETECTS", "Technique"), {"sigmahq"}),
    ("sigmahq-rules", "cve", ["sigmahq-rules"], ("DetectionRule", "DETECTS_VULN", "CVE"), {"sigmahq"}),
    ("nist-sp-800-53", "mitre-d3fend", ["mitre-d3fend"], ("SecurityControl", "IMPLEMENTED_BY", "DefensiveTechnique"),
     {"mitre-d3fend"}),
    ("nist-sp-800-53", "mitre-attack", ["ctid-mappings"], ("SecurityControl", "MITIGATES", "Technique"),
     {"ctid-mappings"}),
    # counted from nist-cprt edges, although nist-csf-2 is READ_FROM nist-oscal: the CSF tree comes
    # from the OSCAL catalog and only these references from the Reference Tool export (etl/sources/csf.py)
    ("nist-csf-2", "nist-sp-800-53", ["nist-csf-2"], ("CSFSubcategory", "REFERENCES_CONTROL", "SecurityControl"),
     {"nist-cprt"}),
    ("openalex", "cwe", ["research-kit-links"], ("Paper", "MENTIONS_CWE", "CWE"), {"research-kit-linker"}),
    ("openalex", "capec", ["research-kit-links"], ("Paper", "MENTIONS_CAPEC", "CAPEC"), {"research-kit-linker"}),
    ("openalex", "mitre-attack", ["research-kit-links"], ("Paper", "MENTIONS_TECHNIQUE", "Technique"),
     {"research-kit-linker"}),
    ("openalex", "cve", ["research-kit-links"], ("Paper", "MENTIONS_CVE", "CVE"), {"research-kit-linker"}),
    ("opensecops-twin", "osv", ["opensecops-twin"], ("SBOMComponent", "VULNERABLE_TO", "Advisory"),
     {"opensecops-twin"}),
]


def check_links(vocabularies=VOCABULARIES, links=LINKS) -> None:
    """Each link joins two vocabularies listed above, and each pair is linked once (a second LINKS_TO edge
    between the same two nodes would be merged into the first, silently)."""
    ids = {v[0] for v in vocabularies}
    unknown = sorted({x for frm, to, asserted, *_ in links for x in (frm, to, *asserted)} - ids)
    if unknown:
        raise ValueError(f"LINKS name vocabularies that VOCABULARIES does not list: {unknown}")
    pairs = [(frm, to) for frm, to, *_ in links]
    dup = sorted({p for p in pairs if pairs.count(p) > 1})
    if dup:
        raise ValueError(f"more than one link between the same two vocabularies: {dup}")


def add_vocabularies(g: Graph, versions: dict[str, str | None], own_versions: dict[str, str | None] | None = None,
                     not_loaded: set[str] = frozenset()) -> dict:
    """Add Vocabulary nodes and LINKS_TO edges; call after every source is loaded and dangling edges removed.

    `versions` is by Source id; `own_versions`, by vocabulary id, overrides it for a vocabulary that has a
    version of its own. A vocabulary in `not_loaded` gets no node, and the links to or from it are left out.
    """
    check_links()
    own_versions = own_versions or {}
    totals: dict[str, int] = defaultdict(int)
    for label, _ in g.nodes:
        totals[label] += 1
    for vid, name, kind, publisher, lic, src, labels in VOCABULARIES:
        if vid in not_loaded:
            continue
        version = own_versions[vid] if vid in own_versions else versions.get(src)
        g.node("Vocabulary", vid, name=name, kind=kind, publisher=publisher, license=lic,
               version=version, defines_labels=labels,
               catalog=None if vid in NOT_IN_CATALOG else "samyama-ontologies", source="cybersec-kg")
        if g.has("Source", src):
            g.edge(("Vocabulary", vid), "READ_FROM", ("Source", src), source="cybersec-kg")
    # one pass over the edges for every link at once
    wanted = defaultdict(list)                       # (from label, rel, to label) -> indexes into LINKS
    for k, (_, _, _, shape, _) in enumerate(LINKS):
        wanted[shape].append(k)
    seen = [[0, set(), set()] for _ in LINKS]       # edges, from ids, to ids
    for (s_l, s_i, r, d_l, d_i), props in g.edges.items():
        for k in wanted.get((s_l, r, d_l), ()):
            if props.get("source") in LINKS[k][4]:
                seen[k][0] += 1
                seen[k][1].add(s_i)
                seen[k][2].add(d_i)
    links = 0
    for (frm, to, asserted, (sl, rel, dl), sources), (n, a, b) in zip(LINKS, seen):
        if frm in not_loaded or to in not_loaded:
            continue
        g.edge(("Vocabulary", frm), "LINKS_TO", ("Vocabulary", to), source="cybersec-kg",
               asserted_by_vocabularies=asserted, relationship=f"{sl}-[:{rel}]->{dl}", edges=n,
               from_nodes=len(a), from_total=totals[sl], to_nodes=len(b), to_total=totals[dl])
        links += 1
    return {"vocabularies": sum(v[0] not in not_loaded for v in VOCABULARIES), "links": links}
