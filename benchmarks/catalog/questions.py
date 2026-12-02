"""CyberSecBench: the question catalog for cybersec-kg.

    python -m benchmarks.catalog.questions --check http://127.0.0.1:8080       # run every entry, report rows and time
    python -m benchmarks.catalog.questions --write benchmarks/catalog/questions.json
    python -m benchmarks.catalog.questions --layout benchmarks/catalog/cybersec.queries.json   # after catalog-build

Each entry is a natural-language question, a difficulty, and one read-only
Cypher query whose values arrive as bound parameters (`$name`), never pasted
into the text. `--write` emits the input `samyama catalog-build` takes; the
blessed catalog it produces (`cybersec.queries.json`) records each entry's row
count and answer hash against the snapshot, and `samyama verify` checks a
restored snapshot against it. Both files have one entry per line (see
`catalog_file`); `--layout` puts the blessed file back into that layout after
`samyama catalog-build` has written it.

Rules every entry follows, because a catalog is only useful if a wrong
answer shows up as a changed hash:

- An ORDER BY that feeds a LIMIT always ends on a unique key, so ties cannot
  change which rows are kept.
- Every query that returns more than one row ends on an ORDER BY that is a
  total order (it ends on a unique id), and a collected list is built from
  rows sorted first, so the answer hash does not depend on the engine's row
  order.
- Floating-point aggregates are rounded, and a division is guarded.
- An entry that returns no rows must be marked unanswerable, and every
  unanswerable entry asks about something that does not exist or rests on a
  false premise.

`--check` is a smoke test: each entry runs, and returns rows exactly when it
is answerable. An aggregate always returns a row, so only the blessed answer
hash (`samyama verify`) says whether its value is right.

Classes (`CLASS` below): supply chain, hierarchy, vector (added once the
embeddings are in), attack paths, remediation inputs, unanswerable.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from benchmarks.catalog import catalog_file, vectors
from benchmarks.catalog.vectors import MISSING_VECTOR, VECTOR_FILE

ENTRIES: list[dict] = []


def q(id: str, difficulty: str, question: str, cypher: str, params: dict | None = None,
      unanswerable: bool = False, paraphrases: tuple[str, ...] = ()) -> None:
    kinds = {bool: "bool", int: "int", float: "float", str: "string"}
    ENTRIES.append({
        "id": id, "question": question, "paraphrases": list(paraphrases), "difficulty": difficulty,
        "cypher": " ".join(cypher.split()), "unanswerable": unanswerable,
        "params": [{"name": k, "type": kinds[type(v)], "sample": v} for k, v in (params or {}).items()],
    })


CLASS = {"sc": "supply chain", "hy": "hierarchy", "vs": "vector", "ap": "attack paths",
         "op": "remediation inputs", "un": "unanswerable"}

# ---------------------------------------------------------------- supply chain (sc)

q("sc01", "easy", "Which advisories affect the package with this purl?",
  "MATCH (p:Package {id: $purl})-[:AFFECTED_BY]->(a:Advisory) RETURN a.id, a.kind, a.status ORDER BY a.id",
  {"purl": "pkg:pypi/pillow"}, paraphrases=("What security advisories exist for Pillow?",))
q("sc02", "easy", "Is this CVE actively exploited, and how likely is exploitation according to EPSS?",
  "MATCH (c:CVE {id: $cve}) RETURN c.id, c.in_kev, c.epss_score, c.epss_percentile, c.cvss_v31_score",
  {"cve": "CVE-2021-44228"}, paraphrases=("Is Log4Shell in the KEV catalog?",))
q("sc03", "medium", "Which open-source packages carry the most actively exploited CVEs?",
  "MATCH (p:Package)-[:AFFECTED_BY]->(:Advisory)-[:ALIASES]->(c:CVE) WHERE c.in_kev = true "
  "RETURN p.id, count(DISTINCT c) AS kev_cves ORDER BY kev_cves DESC, p.id LIMIT 10")
q("sc04", "easy", "How many malicious-package reports does each ecosystem have?",
  "MATCH (p:Package)-[:AFFECTED_BY]->(a:Advisory) WHERE a.kind = 'malicious-package' "
  "RETURN p.ecosystem, count(DISTINCT a) AS reports ORDER BY reports DESC, p.ecosystem")
q("sc05", "medium", "How many packages in this ecosystem have been reported as malicious, and how many reports are there?",
  "MATCH (p:Package)-[:AFFECTED_BY]->(a:Advisory) WHERE p.ecosystem = $eco AND a.kind = 'malicious-package' "
  "RETURN count(DISTINCT p.id) AS packages, count(DISTINCT a.id) AS reports", {"eco": "PyPI"})
q("sc06", "easy", "Which weaknesses (CWEs) are assigned to this CVE?",
  "MATCH (c:CVE {id: $cve})-[e:HAS_WEAKNESS]->(w) RETURN w.id, w.name, e.source ORDER BY w.id, e.source",
  {"cve": "CVE-2021-44228"})
q("sc07", "medium", "Which weaknesses are most common among actively exploited CVEs?",
  "MATCH (c:CVE)-[:HAS_WEAKNESS]->(w:CWE) WHERE c.in_kev = true AND NOT w.id STARTS WITH 'NVD-' "
  "RETURN w.id, w.name, count(DISTINCT c) AS kev_cves ORDER BY kev_cves DESC, w.id LIMIT 10")
q("sc08", "medium", "Which vendors have the most actively exploited CVEs?",
  "MATCH (c:CVE) WHERE c.in_kev = true RETURN c.kev_vendor AS vendor, count(c) AS kev_cves "
  "ORDER BY kev_cves DESC, vendor LIMIT 10")
q("sc09", "medium", "Which actively exploited CVEs are known to be used in ransomware campaigns, for this vendor?",
  "MATCH (c:CVE) WHERE c.in_kev = true AND c.kev_vendor = $vendor AND c.kev_ransomware_use = 'Known' "
  "RETURN c.id, c.kev_product, c.kev_date_added ORDER BY c.id", {"vendor": "Microsoft"})
q("sc10", "hard", "How many products does this CVE affect, per vendor?",
  "MATCH (c:CVE {id: $cve})-[:AFFECTS_PRODUCT]->(p:Product)-[:MADE_BY]->(v:Vendor) "
  "RETURN v.id, count(p) AS products ORDER BY products DESC, v.id", {"cve": "CVE-2021-44228"})
q("sc11", "medium", "Which CVEs that are not yet in KEV have an EPSS score of at least this threshold?",
  "MATCH (c:CVE) WHERE c.epss_score >= $threshold AND c.in_kev = false "
  "RETURN c.id, c.epss_score ORDER BY c.epss_score DESC, c.id LIMIT 20", {"threshold": 0.9})
q("sc12", "medium", "Which ATT&CK techniques do CTID's analysts map this exploited CVE to, and in what role?",
  "MATCH (c:CVE {id: $cve})-[e:MAPS_TO_TECHNIQUE]->(t:Technique) WHERE e.source = 'ctid-mappings' "
  "RETURN t.id, t.name, e.mapping_types ORDER BY t.id", {"cve": "CVE-2021-44228"},
  paraphrases=("What does an attacker do with Log4Shell, according to the CTID mappings?",))
q("sc13", "medium", "In which releases was this package fixed, and by which advisories, in numeric version order?",
  "MATCH (p:Package {id: $purl})-[:AFFECTED_BY]->(a:Advisory)-[:FIXED_IN]->(r:PackageRelease)-[:RELEASE_OF]->(p) "
  "WITH DISTINCT r.version AS version, a.id AS advisory ORDER BY version, advisory "
  "RETURN version, collect(advisory) AS advisories ORDER BY [x IN split(version, '.') | toInteger(x)], version",
  {"purl": "pkg:maven/org.apache.logging.log4j/log4j-core"})
q("sc14", "medium", "Which assets in the twin run a component with an actively exploited CVE, per security zone?",
  "MATCH (z:SecurityZone)<-[:IN_ZONE]-(a:Asset)-[:RUNS]->(:SBOMComponent)-[:VULNERABLE_TO]->(:Advisory)-[:ALIASES]->(c:CVE) "
  "WHERE c.in_kev = true RETURN z.id, count(DISTINCT a) AS assets ORDER BY assets DESC, z.id")
q("sc15", "hard", "Which crown-jewel assets run a component with an actively exploited CVE, and which CVE?",
  "MATCH (a:Asset)-[:RUNS]->(s:SBOMComponent)-[:VULNERABLE_TO]->(:Advisory)-[:ALIASES]->(c:CVE) "
  "WHERE a.is_crown_jewel = true AND c.in_kev = true RETURN DISTINCT a.id, s.purl, c.id ORDER BY a.id, s.purl, c.id")
q("sc16", "medium", "Which twin assets run a vulnerable version of this package?",
  "MATCH (a:Asset)-[:RUNS]->(s:SBOMComponent)-[:INSTANCE_OF]->(p:Package {id: $purl}) "
  "WHERE (s)-[:VULNERABLE_TO]->(:Advisory) RETURN a.id, s.version ORDER BY a.id, s.version",
  {"purl": "pkg:maven/org.apache.struts/struts2-convention-plugin"})
q("sc17", "easy", "How many installed components in the twin are vulnerable, per ecosystem?",
  "MATCH (s:SBOMComponent) WHERE (s)-[:VULNERABLE_TO]->(:Advisory) "
  "RETURN s.ecosystem, count(s) AS vulnerable ORDER BY vulnerable DESC, s.ecosystem")
q("sc18", "hard", "Which packages installed in the twin are affected by an actively exploited CVE, and on how many assets?",
  "MATCH (a:Asset)-[:RUNS]->(s:SBOMComponent)-[:VULNERABLE_TO]->(:Advisory)-[:ALIASES]->(c:CVE) WHERE c.in_kev = true "
  "MATCH (s)-[:INSTANCE_OF]->(p:Package) RETURN p.id, count(DISTINCT a) AS assets, count(DISTINCT c) AS kev_cves "
  "ORDER BY assets DESC, p.id LIMIT 15")
q("sc19", "medium", "How many CVEs were added to the KEV catalog in this year?",
  "MATCH (c:CVE) WHERE c.in_kev = true AND c.kev_date_added STARTS WITH $year RETURN count(c) AS added",
  {"year": "2024"})
q("sc20", "medium", "Which Sigma rules detect exploitation of this CVE?",
  "MATCH (r:DetectionRule)-[:DETECTS_VULN]->(c:CVE {id: $cve}) RETURN r.id, r.title, r.level ORDER BY r.id",
  {"cve": "CVE-2021-44228"})

# ---------------------------------------------------------------- hierarchy (hy)

q("hy01", "easy", "Which weaknesses are direct children of this CWE?",
  "MATCH (c:CWE)-[:CHILD_OF]->(p:CWE {id: $cwe}) RETURN c.id, c.name ORDER BY c.id", {"cwe": "CWE-74"})
q("hy02", "medium", "How many weaknesses sit anywhere below this CWE?",
  "MATCH (c:CWE)-[:CHILD_OF*1..]->(p:CWE {id: $cwe}) RETURN count(DISTINCT c) AS descendants", {"cwe": "CWE-74"})
q("hy03", "medium", "What are all the ancestors of this CWE, up to the pillar?",
  "MATCH (c:CWE {id: $cwe})-[:CHILD_OF*1..]->(a:CWE) RETURN DISTINCT a.id, a.name, a.abstraction ORDER BY a.id",
  {"cwe": "CWE-89"})
q("hy04", "hard", "How many actively exploited CVEs have this weakness or a more specific one under it?",
  "MATCH (c:CVE)-[:HAS_WEAKNESS]->(w:CWE)-[:CHILD_OF*0..]->(:CWE {id: $cwe}) WHERE c.in_kev = true "
  "RETURN count(DISTINCT c) AS kev_cves", {"cwe": "CWE-74"})
q("hy05", "hard", "For each CWE pillar, how many actively exploited CVEs fall under it?",
  "MATCH (c:CVE)-[:HAS_WEAKNESS]->(:CWE)-[:CHILD_OF*0..]->(p:CWE) WHERE c.in_kev = true AND p.abstraction = 'Pillar' "
  "RETURN p.id, p.name, count(DISTINCT c) AS kev_cves ORDER BY kev_cves DESC, p.id")
q("hy06", "easy", "What are the sub-techniques of this ATT&CK technique?",
  "MATCH (s:Technique)-[:CHILD_OF]->(t:Technique {id: $technique}) RETURN s.id, s.name ORDER BY s.id",
  {"technique": "T1059"})
q("hy07", "medium", "Which vocabularies link into ATT&CK, through which relationship, and how much of ATT&CK does each reach?",
  "MATCH (v:Vocabulary)-[l:LINKS_TO]->(:Vocabulary {id: 'mitre-attack'}) "
  "RETURN v.id, l.relationship, l.asserted_by_vocabularies, l.edges, l.to_nodes, l.to_total ORDER BY v.id, l.relationship")
q("hy08", "medium", "Which ATT&CK tactics have the most techniques, counting sub-techniques?",
  "MATCH (t:Technique)-[:IN_TACTIC]->(x:Tactic) WHERE t.status = 'active' "
  "RETURN x.id, x.name, count(DISTINCT t) AS techniques ORDER BY techniques DESC, x.id LIMIT 15")
q("hy09", "easy", "Which defensive techniques are direct children of this D3FEND technique?",
  "MATCH (c:DefensiveTechnique)-[:CHILD_OF]->(p:DefensiveTechnique {id: $d3f}) RETURN c.id, c.name ORDER BY c.id",
  {"d3f": "D3-NTA"})
q("hy10", "medium", "How many kinds of digital artifact sit below this one in D3FEND?",
  "MATCH (c:DigitalArtifact)-[:CHILD_OF*1..]->(p:DigitalArtifact {id: $artifact}) RETURN count(DISTINCT c) AS kinds",
  {"artifact": "Software"})
q("hy11", "easy", "What are the enhancements of this NIST SP 800-53 control?",
  "MATCH (e:SecurityControl)-[:CHILD_OF]->(c:SecurityControl {id: $control}) RETURN e.id, e.title ORDER BY e.id",
  {"control": "ac-2"})
q("hy12", "medium", "How many controls and enhancements does each NIST SP 800-53 family have?",
  "MATCH (c:SecurityControl)-[:IN_FAMILY]->(f:ControlFamily) "
  "RETURN f.id, f.name, count(c) AS controls ORDER BY controls DESC, f.id")
q("hy13", "medium", "How many controls in each family are in the high baseline?",
  "MATCH (c:SecurityControl)-[:IN_FAMILY]->(f:ControlFamily) WHERE c.baseline_high = true "
  "RETURN f.id, count(c) AS high_baseline ORDER BY high_baseline DESC, f.id")
q("hy14", "easy", "Which attack patterns are direct children of this CAPEC pattern?",
  "MATCH (c:CAPEC)-[:CHILD_OF]->(p:CAPEC {id: $capec}) RETURN c.id, c.name ORDER BY c.id", {"capec": "CAPEC-66"})
q("hy15", "medium", "What are the ancestors of this CAPEC attack pattern?",
  "MATCH (c:CAPEC {id: $capec})-[:CHILD_OF*1..]->(a:CAPEC) RETURN DISTINCT a.id, a.name ORDER BY a.id",
  {"capec": "CAPEC-66"})
q("hy16", "medium", "Which weaknesses are members of this CWE grouping?",
  "MATCH (w:CWE)-[:MEMBER_OF]->(g:CWEGrouping {id: $grouping}) RETURN w.id, w.name ORDER BY w.id",
  {"grouping": "CWE-1219"})
q("hy17", "hard", "Under this D3FEND tactic, how many defensive techniques are there at any depth?",
  "MATCH (d:DefensiveTechnique)-[:CHILD_OF*0..]->(top:DefensiveTechnique)-[:IN_DEFENSIVE_TACTIC]->(t:DefensiveTactic {id: $tactic}) "
  "RETURN count(DISTINCT d) AS techniques", {"tactic": "Detect"})
q("hy18", "hard", "How many ATT&CK techniques do this defensive technique and those under it counter, and how many of "
  "those defences counter at least one?",
  "MATCH (d:DefensiveTechnique)-[:CHILD_OF*0..]->(:DefensiveTechnique {id: $d3f}) MATCH (d)-[:COUNTERS]->(t:Technique) "
  "RETURN count(DISTINCT t) AS countered, count(DISTINCT d) AS defences", {"d3f": "D3-NTA"})
q("hy19", "hard", "For each tactic, how many Sigma rules detect its techniques, counting rules on sub-techniques towards the parent?",
  "MATCH (r:DetectionRule)-[:DETECTS]->(s:Technique)-[:CHILD_OF*0..1]->(t:Technique)-[:IN_TACTIC]->(x:Tactic) "
  "WHERE x.domain = 'enterprise-attack' RETURN x.name, count(DISTINCT r) AS rules ORDER BY rules DESC, x.name")
q("hy20", "medium", "How deep is the CWE hierarchy below this pillar, and how many weaknesses are at each depth?",
  "MATCH p = (c:CWE)-[:CHILD_OF*1..]->(:CWE {id: $cwe}) WITH c, min(length(p)) AS depth "
  "RETURN depth, count(c) AS weaknesses ORDER BY depth", {"cwe": "CWE-707"})

# ---------------------------------------------------------------- vector (vs)
# Semantic search over registry text, alone and combined with graph hops,
# filters and the CWE hierarchy. A catalog parameter cannot be a vector, so each
# entry carries its query vector as a literal, read from query_vectors.json
# (written by `--embed`, which records the model and its digest). The literal
# is filled in when the entries are written or checked (`resolved`), from the
# file as it is then, not when this module is imported. It stays a literal in
# the blessed catalog: the answers hold for those vectors, so new vectors (a
# new model) mean re-blessing, which is what `--embed` says.
#
# These entries rank by an exact cosine scan (`vector.similarity.cosine`), not
# the HNSW index: the index is rebuilt on every restore and two builds can
# order near-tied results differently, so `samyama verify` failed an
# index-backed entry on one of two runs (docs/engine-notes.md, item 10). The
# scan returns the same top-k as the index did whenever the index was exact.
# The MCP tool `semantic_search` uses the index. Scores are (1 + cosine) / 2.

def resolved() -> list[dict]:
    """ENTRIES with their query vectors filled in from query_vectors.json as it is now."""
    return vectors.resolved(ENTRIES)


def vq(id: str, difficulty: str, question: str, label: str, k: int, tail: str, where: str = "") -> None:
    """Rank `label` nodes by exact cosine to the stored query vector, keep the top k, then `tail`."""
    q(id, difficulty, question,
      f"MATCH (n:{label}) WHERE n.embedding IS NOT NULL {where} "
      f"WITH n, vector.similarity.cosine(n.embedding, <query vector {id}>) AS score "
      f"ORDER BY score DESC, n.id LIMIT {k} " + tail)


vq("vs01", "easy", "Which ATT&CK techniques are closest in meaning to stealing credentials from process memory?",
   "Technique", 5, "RETURN n.id, n.name, round(score, 4) AS score")
vq("vs02", "easy", "Which weaknesses are closest in meaning to an attacker injecting SQL through a login form?",
   "CWE", 5, "RETURN n.id, n.name, round(score, 4) AS score")
vq("vs03", "easy", "Which Sigma rules are closest in meaning to ransomware encrypting files on network shares?",
   "DetectionRule", 5, "RETURN n.id, n.title, round(score, 4) AS score")
vq("vs04", "medium", "Which actively exploited CVEs are closest in meaning to an authentication bypass in a VPN appliance, and how likely is exploitation?",
   "CVE", 10, "RETURN n.id, n.kev_vendor, n.kev_product, n.epss_score, round(score, 4) AS score", "AND n.in_kev = true")
vq("vs05", "easy", "Which CAPEC attack patterns are closest in meaning to a phishing email with a malicious link?",
   "CAPEC", 5, "RETURN n.id, n.name, round(score, 4) AS score")
vq("vs06", "medium", "Which techniques are closest in meaning to lateral movement over remote desktop, and how many threat groups use each?",
   "Technique", 5, "OPTIONAL MATCH (g:ThreatGroup)-[:USES]->(n) "
   "RETURN n.id, n.name, round(score, 4) AS score, count(g) AS groups ORDER BY score DESC, n.id")
vq("vs07", "medium", "Which high- or critical-level Sigma rules are closest in meaning to PowerShell downloading and running a script?",
   "DetectionRule", 8, "RETURN n.id, n.title, n.level, round(score, 4) AS score", "AND n.level IN ['high', 'critical']")
vq("vs08", "hard", "Which weaknesses are closest in meaning to a buffer overflow while parsing network packets, and under which CWE pillar does each fall?",
   "CWE", 10, "MATCH (n)-[:CHILD_OF*0..]->(p:CWE) WHERE p.abstraction = 'Pillar' "
   "RETURN DISTINCT n.id, p.id ORDER BY n.id, p.id")
vq("vs09", "hard", "Which techniques are closest in meaning to data exfiltration over DNS, and how many D3FEND defences counter each?",
   "Technique", 10, "OPTIONAL MATCH (d:DefensiveTechnique)-[:COUNTERS]->(n) "
   "RETURN n.id, n.name, round(score, 4) AS score, count(d) AS defences ORDER BY score DESC, n.id")
vq("vs10", "medium", "Which actively exploited CVEs are closest in meaning to remote code execution in Microsoft Exchange?",
   "CVE", 10, "RETURN n.id, n.kev_product, n.kev_ransomware_use, round(score, 4) AS score", "AND n.kev_vendor = 'Microsoft'")
vq("vs11", "hard", "Which weaknesses are closest in meaning to deserialization of untrusted data, and which CAPEC attack patterns exploit them?",
   "CWE", 5, "MATCH (n)-[:EXPLOITED_BY]->(c:CAPEC) RETURN n.id, c.id, c.name ORDER BY n.id, c.id")
vq("vs12", "medium", "Which techniques are closest in meaning to persistence through scheduled tasks, and how many Sigma rules detect each?",
   "Technique", 10, "OPTIONAL MATCH (r:DetectionRule)-[:DETECTS]->(n) "
   "RETURN n.id, n.name, round(score, 4) AS score, count(r) AS rules ORDER BY score DESC, n.id")
vq("vs13", "hard", "For the techniques closest in meaning to password brute forcing, which NIST SP 800-53 controls stand behind the defences that counter them?",
   "Technique", 10, "MATCH (s:SecurityControl)-[:IMPLEMENTED_BY]->(:DefensiveTechnique)-[:COUNTERS]->(n) "
   "RETURN DISTINCT n.id, s.id, s.label ORDER BY n.id, s.id")
vq("vs14", "medium", "Which active techniques in the Stealth tactic are closest in meaning to hiding malicious code inside image files?",
   "Technique", 10, "RETURN n.id, n.name, round(score, 4) AS score",
   "AND n.status = 'active' AND EXISTS { MATCH (n)-[:IN_TACTIC]->(:Tactic {name: 'Stealth'}) }")
vq("vs15", "hard", "Which actively exploited CVEs closest in meaning to remote code execution in Apache Struts are installed on assets of the synthetic enterprise?",
   "CVE", 25, "MATCH (n)<-[:ALIASES]-(:Advisory)<-[:VULNERABLE_TO]-(:SBOMComponent)<-[:RUNS]-(a:Asset) "
   "RETURN DISTINCT n.id, a.id ORDER BY n.id, a.id", "AND n.in_kev = true")

# ---------------------------------------------------------------- attack paths on the twin (ap)

q("ap01", "easy", "Which assets can be reached directly from the internet?",
  "MATCH (:Asset {kind: 'internet'})-[:OPENS]->(f:NetworkFlow)-[:REACHES]->(a:Asset) "
  "RETURN DISTINCT a.id, a.kind, f.port ORDER BY a.id, f.port")
q("ap02", "medium", "How many hops does an attacker on the internet need to reach each crown-jewel asset it can reach "
  "within 5 hops?",
  "MATCH p = (:Asset {kind: 'internet'})-[:OPENS|REACHES*2..10]->(c:Asset) WHERE c.is_crown_jewel = true "
  "RETURN c.id, min(length(p)) / 2 AS hops ORDER BY hops, c.id")
q("ap03", "hard", "Which crown-jewel assets cannot be reached from the internet within 5 hops?",
  "MATCH (c:Asset) WHERE c.is_crown_jewel = true "
  "AND NOT EXISTS { MATCH (:Asset {kind: 'internet'})-[:OPENS|REACHES*2..10]->(c) } RETURN c.id ORDER BY c.id")
q("ap04", "easy", "Which network flows are misconfigured, and what do they connect?",
  "MATCH (s:Asset)-[:OPENS]->(f:NetworkFlow)-[:REACHES]->(d:Asset) WHERE f.misconfigured = true "
  "RETURN f.id, s.id, d.id, f.port, f.protocol ORDER BY f.id")
q("ap05", "medium", "Which assets can be reached from this asset within two hops?",
  "MATCH (s:Asset {id: $asset})-[:OPENS|REACHES*2..4]->(d:Asset) WHERE d <> s RETURN DISTINCT d.id ORDER BY d.id",
  {"asset": "dmz-025"})
q("ap06", "hard", "According to CTID's mappings, which ATT&CK techniques do the exploited CVEs on internet-exposed assets lead to?",
  "MATCH (a:Asset)-[:RUNS]->(:SBOMComponent)-[:VULNERABLE_TO]->(:Advisory)-[:ALIASES]->(c:CVE)-[e:MAPS_TO_TECHNIQUE]->(t:Technique) "
  "WHERE a.internet_exposed = true AND e.source = 'ctid-mappings' "
  "RETURN t.id, t.name, count(DISTINCT a) AS assets, count(DISTINCT c) AS cves ORDER BY assets DESC, t.id")
q("ap07", "hard", "Which internet-exposed assets run a component with an actively exploited CVE?",
  "MATCH (a:Asset)-[:RUNS]->(:SBOMComponent)-[:VULNERABLE_TO]->(:Advisory)-[:ALIASES]->(c:CVE) "
  "WHERE a.internet_exposed = true AND c.in_kev = true WITH DISTINCT a.id AS asset, c.id AS cve ORDER BY asset, cve "
  "RETURN asset, collect(cve) AS kev_cves ORDER BY asset")
q("ap08", "hard", "Which ATT&CK techniques could follow from the actively exploited CVEs on internet-exposed assets, through their weaknesses and CAPEC attack patterns?",
  "MATCH (a:Asset)-[:RUNS]->(:SBOMComponent)-[:VULNERABLE_TO]->(:Advisory)-[:ALIASES]->(c:CVE)-[:HAS_WEAKNESS]->(:CWE)"
  "-[:EXPLOITED_BY]->(:CAPEC)-[:MAPS_TO_TECHNIQUE]->(t:Technique) WHERE a.internet_exposed = true AND c.in_kev = true "
  "RETURN t.id, t.name, count(DISTINCT a) AS assets ORDER BY assets DESC, t.id")
q("ap09", "medium", "Which crown-jewel assets are reachable through a misconfigured flow?",
  "MATCH (s:Asset)-[:OPENS]->(f:NetworkFlow)-[:REACHES]->(c:Asset) WHERE f.misconfigured = true AND c.is_crown_jewel = true "
  "RETURN c.id, s.id, f.port ORDER BY c.id, s.id, f.port")
q("ap10", "medium", "Which assets outside the crown-jewel zone open flows into it, and from which zone?",
  "MATCH (z:SecurityZone)<-[:IN_ZONE]-(s:Asset)-[:OPENS]->(:NetworkFlow)-[:REACHES]->(d:Asset)-[:IN_ZONE]->(:SecurityZone {id: 'Data-Crown-Jewels'}) "
  "WHERE z.id <> 'Data-Crown-Jewels' RETURN z.id, count(DISTINCT s) AS sources ORDER BY sources DESC, z.id")
q("ap11", "medium", "Which ports carry flows into the crown-jewel zone?",
  "MATCH (:Asset)-[:OPENS]->(f:NetworkFlow)-[:REACHES]->(:Asset)-[:IN_ZONE]->(:SecurityZone {id: 'Data-Crown-Jewels'}) "
  "RETURN f.port, f.protocol, count(f) AS flows ORDER BY flows DESC, f.port, f.protocol")
q("ap12", "medium", "Which teams own crown-jewel assets that the internet can reach within 5 hops?",
  "MATCH (:Asset {kind: 'internet'})-[:OPENS|REACHES*2..10]->(c:Asset) WHERE c.is_crown_jewel = true "
  "RETURN c.owner_team, count(DISTINCT c) AS assets ORDER BY assets DESC, c.owner_team")
q("ap13", "easy", "Which assets does this asset open flows to directly?",
  "MATCH (s:Asset {id: $asset})-[:OPENS]->(f:NetworkFlow)-[:REACHES]->(d:Asset) RETURN d.id, f.port ORDER BY d.id, f.port",
  {"asset": "dmz-025"})
q("ap14", "hard", "Which flows go from a lower-trust zone into a higher-trust zone?",
  "MATCH (zs:SecurityZone)<-[:IN_ZONE]-(:Asset)-[:OPENS]->(f:NetworkFlow)-[:REACHES]->(:Asset)-[:IN_ZONE]->(zd:SecurityZone) "
  "WHERE zs.trust_level < zd.trust_level RETURN zs.id, zd.id, count(f) AS flows ORDER BY flows DESC, zs.id, zd.id")
q("ap15", "hard", "On the shortest routes from the internet to this crown-jewel asset, which assets does the attacker pass through?",
  "MATCH p = (:Asset {kind: 'internet'})-[:OPENS|REACHES*2..10]->(:Asset {id: $asset}) WITH min(length(p)) AS shortest "
  "MATCH p = (:Asset {kind: 'internet'})-[:OPENS|REACHES*2..10]->(:Asset {id: $asset}) WHERE length(p) = shortest "
  "RETURN [n IN nodes(p) WHERE n:Asset | n.id] AS route ORDER BY route",
  {"asset": "datacrownjewels-002"})

# ---------------------------------------------------------------- remediation inputs (op)

# op04: per (component, CVE) finding, whether any action removes it; then each removing action once
OP04 = ("MATCH (a:Asset {id: $asset})-[:RUNS]->(s:SBOMComponent)-[:VULNERABLE_TO]->(adv:Advisory)-[:ALIASES]->(c:CVE) "
        "WHERE c.in_kev = true OPTIONAL MATCH (r:RemediationAction)-[:APPLIES_TO]->(s) WHERE (r)-[:REMEDIATES]->(adv) "
        "WITH s.id AS component, c.id AS cve, collect(r.id) AS fixes "
        "WITH count(DISTINCT cve) AS kev_cves, sum(CASE WHEN size(fixes) = 0 THEN 1 ELSE 0 END) AS findings_left "
        "OPTIONAL MATCH (:Asset {id: $asset})-[:RUNS]->(s:SBOMComponent)<-[:APPLIES_TO]-(r:RemediationAction)"
        "-[:REMEDIATES]->(adv:Advisory)-[:ALIASES]->(c:CVE) WHERE c.in_kev = true AND (s)-[:VULNERABLE_TO]->(adv) "
        "WITH DISTINCT kev_cves, findings_left, r.id AS action, r.cost_hours AS h ORDER BY action "
        "RETURN kev_cves, findings_left, collect(action) AS actions, sum(h) AS hours")

q("op01", "medium", "How many engineering hours would it take to apply every upgrade that removes an actively exploited CVE from a crown-jewel asset?",
  "MATCH (r:RemediationAction)-[:APPLIES_TO]->(s:SBOMComponent)<-[:RUNS]-(a:Asset) WHERE a.is_crown_jewel = true "
  "AND EXISTS { MATCH (r)-[:REMEDIATES]->(:Advisory)-[:ALIASES]->(c:CVE) WHERE c.in_kev = true } "
  "WITH DISTINCT r RETURN count(r) AS actions, sum(r.cost_hours) AS hours")
q("op02", "medium", "Which upgrades remove the most advisories per hour of work?",
  "MATCH (r:RemediationAction)-[:REMEDIATES]->(a:Advisory) WHERE r.cost_hours > 0 WITH r, count(DISTINCT a) AS advisories "
  "RETURN r.id, advisories, r.cost_hours, round(1.0 * advisories / r.cost_hours, 3) AS per_hour "
  "ORDER BY per_hour DESC, r.id LIMIT 10")
q("op03", "easy", "Which segmentation actions close misconfigured flows, and what do they cost?",
  "MATCH (r:RemediationAction)-[:CLOSES]->(f:NetworkFlow) RETURN r.id, f.id, f.misconfigured, r.cost_hours ORDER BY r.id")
q("op04", "hard", "For this crown-jewel asset, which actions remove its actively exploited CVEs, at what total cost, "
  "and do they remove all of them?",
  OP04, {"asset": "datacrownjewels-001"})
q("op05", "hard", "Which upgrades remove the most exploitation risk, measured as the sum of EPSS over the distinct CVEs they fix?",
  "MATCH (r:RemediationAction)-[:REMEDIATES]->(:Advisory)-[:ALIASES]->(c:CVE) WITH DISTINCT r, c "
  "WITH r, count(c) AS cves, round(sum(coalesce(c.epss_score, 0.0)), 4) AS epss_removed "
  "RETURN r.id, cves, epss_removed, r.cost_hours ORDER BY epss_removed DESC, r.id LIMIT 10")
q("op06", "medium", "Which upgrades of at most this many hours remove an actively exploited CVE?",
  "MATCH (r:RemediationAction)-[:REMEDIATES]->(:Advisory)-[:ALIASES]->(c:CVE) WHERE c.in_kev = true AND r.cost_hours <= $hours "
  "RETURN r.id, r.cost_hours, count(DISTINCT c) AS kev_cves ORDER BY kev_cves DESC, r.id", {"hours": 4})
q("op07", "easy", "How many flows enter each crown-jewel asset?",
  "MATCH (:Asset)-[:OPENS]->(f:NetworkFlow)-[:REACHES]->(c:Asset) WHERE c.is_crown_jewel = true "
  "RETURN c.id, count(f) AS inbound ORDER BY inbound DESC, c.id")
q("op08", "easy", "What do the remediation actions cost in total, by kind and disruption?",
  "MATCH (r:RemediationAction) RETURN r.kind, r.disruption, count(r) AS actions, sum(r.cost_hours) AS hours "
  "ORDER BY r.kind, r.disruption")
q("op09", "medium", "How many upgrades does each security zone need, and how many hours do they take?",
  "MATCH (z:SecurityZone)<-[:IN_ZONE]-(:Asset)-[:RUNS]->(s:SBOMComponent)<-[:APPLIES_TO]-(r:RemediationAction) "
  "WITH DISTINCT z, r RETURN z.id, count(r) AS upgrades, sum(r.cost_hours) AS hours ORDER BY hours DESC, z.id")
q("op10", "medium", "Which advisories are removed by more than one action?",
  "MATCH (r:RemediationAction)-[:REMEDIATES]->(a:Advisory) WITH a, count(r) AS actions WHERE actions > 1 "
  "RETURN count(a) AS advisories, max(actions) AS most_actions")
q("op11", "medium", "How many hours would removing every advisory take, against removing only those with an actively exploited CVE?",
  "MATCH (r:RemediationAction)-[:REMEDIATES]->(:Advisory) WITH DISTINCT r WITH sum(r.cost_hours) AS all_hours "
  "OPTIONAL MATCH (k:RemediationAction)-[:REMEDIATES]->(:Advisory)-[:ALIASES]->(c:CVE) WHERE c.in_kev = true "
  "WITH DISTINCT all_hours, k RETURN all_hours, sum(k.cost_hours) AS kev_hours")
q("op12", "hard", "Ranked by actively exploited CVEs removed and then by cost, which upgrades should go first?",
  "MATCH (r:RemediationAction)-[:REMEDIATES]->(:Advisory)-[:ALIASES]->(c:CVE) WHERE c.in_kev = true "
  "RETURN r.id, count(DISTINCT c) AS kev_cves, r.cost_hours ORDER BY kev_cves DESC, r.cost_hours, r.id LIMIT 15")
q("op13", "medium", "Which assets does each segmentation action cut off, and are they crown jewels?",
  "MATCH (r:RemediationAction)-[:CLOSES]->(f:NetworkFlow)-[:REACHES]->(c:Asset) "
  "RETURN r.id, c.id, c.is_crown_jewel ORDER BY r.id")
q("op14", "medium", "For each crown-jewel asset, how many vulnerable components does it run and how many hours would patching all of them take?",
  "MATCH (a:Asset)-[:RUNS]->(s:SBOMComponent)<-[:APPLIES_TO]-(:RemediationAction) WHERE a.is_crown_jewel = true "
  "WITH a, count(DISTINCT s.purl) AS components "
  "MATCH (a)-[:RUNS]->(:SBOMComponent)<-[:APPLIES_TO]-(r:RemediationAction) WITH DISTINCT a, components, r "
  "RETURN a.id, components, sum(r.cost_hours) AS hours ORDER BY hours DESC, a.id")
q("op15", "easy", "Which assets have the most vulnerable components to patch?",
  "MATCH (a:Asset)-[:RUNS]->(s:SBOMComponent) WHERE (s)-[:VULNERABLE_TO]->(:Advisory) "
  "RETURN a.id, count(s) AS vulnerable ORDER BY vulnerable DESC, a.id LIMIT 10")

# ---------------------------------------------------------------- unanswerable (un)
# Each asks about something that does not exist, or rests on a false premise.
# The right answer is "there is no such thing", not a guess.

q("un01", "easy", "What is the CVSS score of CVE-2031-99999?",
  "MATCH (c:CVE {id: $cve}) RETURN c.cvss_v31_score", {"cve": "CVE-2031-99999"}, unanswerable=True)
q("un02", "easy", "Which advisories affect the PyPI package requestz-secure-pro?",
  "MATCH (p:Package {id: $purl})-[:AFFECTED_BY]->(a:Advisory) RETURN a.id", {"purl": "pkg:pypi/requestz-secure-pro"},
  unanswerable=True)
q("un03", "easy", "Which tactic does ATT&CK technique T9999 belong to?",
  "MATCH (t:Technique {id: $technique})-[:IN_TACTIC]->(x:Tactic) RETURN x.name", {"technique": "T9999"}, unanswerable=True)
q("un04", "easy", "What are the children of CWE-99999?",
  "MATCH (c:CWE)-[:CHILD_OF]->(:CWE {id: $cwe}) RETURN c.id", {"cwe": "CWE-99999"}, unanswerable=True)
q("un05", "medium", "Which D3FEND technique is called Quantum Packet Firewall?",
  "MATCH (d:DefensiveTechnique) WHERE d.name = $name RETURN d.id", {"name": "Quantum Packet Firewall"}, unanswerable=True)
q("un06", "medium", "Which actively exploited CVEs have an EPSS score above 1?",
  "MATCH (c:CVE) WHERE c.in_kev = true AND c.epss_score > 1.0 RETURN c.id", unanswerable=True)
q("un07", "easy", "Which crown-jewel assets are in the Moon-Base zone?",
  "MATCH (a:Asset)-[:IN_ZONE]->(:SecurityZone {id: $zone}) WHERE a.is_crown_jewel = true RETURN a.id",
  {"zone": "Moon-Base"}, unanswerable=True)
q("un08", "medium", "Which CVEs were published before 1980?",
  "MATCH (c:CVE) WHERE c.published < '1980' RETURN c.id", unanswerable=True)
q("un09", "easy", "What does NIST SP 800-53 control ZZ-99 require?",
  "MATCH (c:SecurityControl {id: $control}) RETURN c.title", {"control": "zz-99"}, unanswerable=True)
q("un10", "easy", "Which techniques does the threat group APT-777-Nonexistent use?",
  "MATCH (g:ThreatGroup)-[:USES]->(t:Technique) WHERE g.name = $group RETURN t.id", {"group": "APT-777-Nonexistent"},
  unanswerable=True)
q("un11", "hard", "Which CVEs outside KEV are known to be used by ransomware?",
  "MATCH (c:CVE) WHERE c.in_kev = false AND c.kev_ransomware_use = 'Known' RETURN c.id", unanswerable=True)
q("un12", "medium", "In which release was the npm package left-padz-ultra fixed?",
  "MATCH (:Package {id: $purl})-[:AFFECTED_BY]->(:Advisory)-[:FIXED_IN]->(r:PackageRelease) RETURN r.version",
  {"purl": "pkg:npm/left-padz-ultra"}, unanswerable=True)
q("un13", "medium", "How does an attacker on the internet reach the asset payroll-mainframe-01?",
  "MATCH p = (:Asset {kind: 'internet'})-[:OPENS|REACHES*2..10]->(:Asset {id: $asset}) RETURN length(p)",
  {"asset": "payroll-mainframe-01"}, unanswerable=True)
q("un14", "easy", "What is CAPEC-99999 about?",
  "MATCH (p:CAPEC {id: $capec}) RETURN p.name, p.description", {"capec": "CAPEC-99999"}, unanswerable=True)
q("un15", "hard", "Which Sigma rules detect CVE-2021-44228 on the macOS kernel, according to D3FEND?",
  "MATCH (r:DetectionRule)-[:DETECTS_VULN]->(c:CVE {id: $cve}) WHERE r.logsource_product = 'macos-kernel-d3fend' RETURN r.id",
  {"cve": "CVE-2021-44228"}, unanswerable=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="the cybersec-kg question catalog")
    ap.add_argument("--check", metavar="URL", help="run every entry against this server")
    ap.add_argument("--only", help="comma-separated ids or id prefixes")
    ap.add_argument("--write", type=Path, help="write the catalog-build input here")
    ap.add_argument("--layout", type=Path, help="rewrite this catalog file with one entry per line")
    ap.add_argument("--embed", action="store_true", help="(re)compute query_vectors.json with the local Ollama")
    a = ap.parse_args(argv)
    if a.embed:
        return vectors.embed()
    if a.layout:
        print(f"rewrote {a.layout}: {catalog_file.relayout(a.layout)} entries, one per line")
        return 0
    entries = resolved()
    ids = [e["id"] for e in ENTRIES]
    dup = {i for i in ids if ids.count(i) > 1}
    if dup:
        raise SystemExit(f"duplicate ids: {sorted(dup)}")
    sel = [e for e in entries if not a.only or any(e["id"].startswith(x) for x in a.only.split(","))]
    bad = 0
    if a.check:
        for e in sel:
            rows, secs, info = catalog_file.run(a.check, e)
            ok = rows > 0 if not e["unanswerable"] else rows == 0
            bad += not ok
            print(f"{'ok ' if ok else 'BAD'} {e['id']:5} rows={rows:<4} {secs:6.2f}s  {info}", flush=True)
        n_un = sum(e["unanswerable"] for e in ENTRIES)
        print(f"{len(sel) - bad}/{len(sel)} as expected; catalog has {len(ENTRIES)} entries, {n_un} unanswerable")
    if a.write:
        stale = [e["id"] for e in entries if MISSING_VECTOR in e["cypher"]]
        if stale:
            raise SystemExit(f"no current query vector for {stale} (missing from {VECTOR_FILE.name}, or written "
                             "for other text): run --embed first, so --write does not emit a placeholder")
        catalog_file.write(a.write, entries)
        print(f"wrote {a.write}: {len(ENTRIES)} entries")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
