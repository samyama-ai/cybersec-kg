// cybersec-kg -- schema
//
// The question this graph answers:
//   Starting from a piece of software (a package, or a whole lockfile/SBOM),
//   which known vulnerabilities reach it, which of those are being exploited
//   now, what kind of weakness each one is, how attackers use that weakness,
//   which defences and detections counter it, which security controls require
//   those defences -- and, under a fixed engineering budget, which fixes cut
//   the most attack paths to the assets that matter?
//
// The chain, one hop per registry:
//
//   Package --AFFECTED_BY--> Advisory --ALIASES--> CVE --HAS_WEAKNESS--> CWE
//     --EXPLOITED_BY--> CAPEC --MAPS_TO_TECHNIQUE--> Technique
//     <--COUNTERS-- DefensiveTechnique <--IMPLEMENTED_BY-- SecurityControl
//     <--DETECTS--  DetectionRule
//
// Every node and every edge comes from a public registry listed in
// PROVENANCE.md, or from the deterministic synthetic twin (layer 6). Nothing
// here is model-generated (TRUST-05): literature lives in the companion
// cybersec-research-kg and joins this graph only on the shared ids below.
//
// ===========================================================================
// CONVENTIONS (apply to every label and edge below)
// ===========================================================================
//
// C1. `id` is the upstream registry's own identifier, written exactly as the
//     registry writes it: CVE-2024-3094, CWE-79, CAPEC-66, T1059.001, TA0002,
//     M1036, G0007, S0154, C0024, DS0009, DC0021, D3-FA, ac-2, ac-2.1,
//     PR.AA-01, a Sigma rule UUID, a purl (pkg:pypi/requests). These are the
//     federation keys with cybersec-research-kg, so they are never rewritten.
//
// C2. Every node carries `source` (a Source.id from PROVENANCE.md). Every edge
//     carries `source` as well: the registry that asserted the link. Where two
//     registries assert the same link (CWE<->CAPEC is published by both CWE
//     and CAPEC; CAPEC<->ATT&CK by both CAPEC and ATT&CK), the edge is stored
//     once and `asserted_by` lists every registry that asserts it. The paper's
//     bridge-coverage audit counts on this; do not collapse it.
//
// C3. Dates are ISO-8601 strings (YYYY-MM-DD, or full timestamps where the
//     registry gives one). Scores are floats as published, never rescaled.
//
// C4. A record the registry marks rejected, deprecated, revoked or withdrawn
//     is loaded with `status` set accordingly, not dropped, so counts match
//     the upstream file. Queries that want live records filter on `status`.
//
// C5. Hierarchies use one edge type, CHILD_OF (child -> parent), in every
//     taxonomy (CWE, CAPEC, ATT&CK sub-techniques, D3FEND, digital artifacts,
//     NIST controls, CSF). The taxonomies share no nodes, so one hierarchy
//     index serves them all and a roll-up from a CWE can only reach CWEs.
//
// ===========================================================================
// PROVENANCE
// ===========================================================================
//
// (:Source {id, name, uri, license, verdict, attribution,
//           version, retrieved_at, sha256, record_count})
//   One node per row of PROVENANCE.md. `version`, `retrieved_at` and `sha256`
//   are written by the fetch step, so a loaded graph states exactly which
//   release of each registry it holds.
//
// ===========================================================================
// LAYER 1 -- SOFTWARE SUPPLY CHAIN  (source: osv)
// ===========================================================================
//
// (:Ecosystem      {id, name, source})                          // PyPI, crates.io, npm, Maven, Go, Debian, ...
// (:Package        {id, name, ecosystem, source})               // id = purl without version
// (:PackageRelease {id, package, version, source})              // id = purl@version; only versions an advisory names
// (:Advisory       {id, summary, published, modified,         // details stay in raw/  // GHSA-*, PYSEC-*, RUSTSEC-*, GO-*, MAL-*, ...
//                   withdrawn, status, kind, severity_cvss,      // kind = vulnerability | malicious-package (MAL-*)
//                   severity_label, source})
//
// (Package)-[:IN_ECOSYSTEM {source}]->(Ecosystem)
// (PackageRelease)-[:RELEASE_OF {source}]->(Package)
// (Package)-[:AFFECTED_BY {ranges, introduced, fixed, last_affected,
//                          versions, all_versions, source}]->(Advisory)   // versions: exact list, only when no range
//     `ranges` keeps the OSV range object as JSON text. Enumerating every
//     affected version as a node would add millions of nodes and say nothing
//     the range does not.
// (Advisory)-[:FIXED_IN {source}]->(PackageRelease)
// (Advisory)-[:ALIASES {source}]->(CVE)
// (Advisory)-[:HAS_WEAKNESS {source}]->(CWE)       // GHSA carries CWE ids, which covers advisories with no CVE
//
// ===========================================================================
// LAYER 2 -- VULNERABILITIES AND LIVE EXPLOITABILITY  (nvd, cisa-kev, first-epss)
// ===========================================================================
//
// (:CVE {id, description, published, last_modified, status,     // status = NVD vulnStatus
//        cvss_v31_score, cvss_v31_vector, cvss_v31_severity,
//        cvss_v40_score, cvss_v40_vector, cvss_v40_severity,
//        epss_score, epss_percentile, epss_date, epss_model,     // first-epss
//        in_kev, kev_date_added, kev_due_date,                   // cisa-kev; in_kev = false when absent
//        kev_ransomware_use, kev_required_action,
//        embedding, source})
//   EPSS and KEV are properties, not nodes: they describe one CVE each, and a
//   query filters on them far more often than it traverses to them. Both
//   change daily, so `epss_date` and Source.version pin what was loaded.
//
// (:Vendor  {id, name, source})                                  // from CPE vendor field
// (:Product {id, name, vendor, part, source})                    // id = vendor:product; part = a | o | h
//
// (CVE)-[:HAS_WEAKNESS {source, asserted_by, mapping}]->(CWE)
//     `asserted_by` records who assigned the CWE (NVD analyst or the CNA, both
//     present in the NVD record) and `mapping` is Primary or Secondary.
//     CISA KEV also lists CWEs per entry; those arrive with source cisa-kev.
//     NVD's placeholders NVD-CWE-noinfo and NVD-CWE-Other become CWE nodes
//     with is_placeholder = true, so the audit can count them instead of
//     losing them.
// (CVE)-[:AFFECTS_PRODUCT {vulnerable, versions, source}]->(Product)
//     One edge per CVE and product. `versions` lists the vulnerable CPE matches
//     compactly: '2.5.10', '[2.0, 2.5.13)' (from 2.0, up to but not 2.5.13),
//     '*' for all versions. The full CPE records stay in raw/.
// (Product)-[:MADE_BY {source}]->(Vendor)
//
// ===========================================================================
// LAYER 3 -- WEAKNESS AND ATTACK-PATTERN BRIDGE  (mitre-cwe, mitre-capec)
// ===========================================================================
//
// (:CWE {id, name, abstraction, structure, status,               // abstraction = Pillar | Class | Base | Variant
//        description, likelihood_of_exploit, is_placeholder,
//        embedding, source})
// (:CWEGrouping {id, name, status, description, source})          // CWE 5.0 renamed categories to groupings (same ids)
// (:CWEView {id, name, type, status, source})                    // groupings and lists such as
//                                                                // "Weaknesses in OWASP Top Ten (2021)" are views,
//                                                                // so OWASP's CC BY-SA text is never needed
// (:CAPEC {id, name, abstraction, status,                        // abstraction = Meta | Standard | Detailed
//          likelihood_of_attack, typical_severity,
//          description, embedding, source})
//
// (CWE)-[:CHILD_OF {view, ordinal, source}]->(CWE)
//     Loaded from view 1000 (Complete Weakness Hierarchy) and view 1194 (Hardware
//     Design) only. Mixing the other views in can make the graph cyclic; the
//     test suite checks it stays acyclic.
// (CWE)-[:MEMBER_OF {view, source}]->(CWEGrouping)
// (CWE|CWEGrouping)-[:MEMBER_OF {view, source}]->(CWEView)
// (CVE)-[:HAS_WEAKNESS {target_is_grouping: true, ...}]->(CWEGrouping)   // when a CVE cites a grouping id
// (CWE)-[:EXPLOITED_BY {source, asserted_by}]->(CAPEC)
// (CAPEC)-[:CHILD_OF {source}]->(CAPEC)
// (CAPEC)-[:MAPS_TO_TECHNIQUE {source, asserted_by}]->(Technique)
//
// ===========================================================================
// LAYER 4 -- ADVERSARY TRADECRAFT  (mitre-attack; Enterprise, Mobile, ICS)
// ===========================================================================
//
// (:Tactic        {id, name, shortname, domain, description, source})
// (:Technique     {id, stix_id, name, description, domains, platforms,
//                  is_subtechnique, status, version, embedding, source})
// (:Technique:SubTechnique {...same properties...})              // T1059.001 carries both labels
// (:Mitigation    {id, name, description, domains, source})
// (:ThreatGroup   {id, name, aliases, description, source})
// (:Software      {id, name, kind, aliases, platforms, source})  // kind = malware | tool
// (:Campaign      {id, name, first_seen, last_seen, source})
// (:DetectionStrategy {id, name, domains, status, source})       // DET0103
// (:Analytic      {id, name, platforms, source})                 // AN0110
// (:DataComponent {id, name, status, source})                    // DC0084
// (:DataSource    {id, name, status, source})                    // DS0009; every one is deprecated in v20.1
//
// (Technique)-[:CHILD_OF {source}]->(Technique)                  // sub-technique -> parent
// (Technique)-[:IN_TACTIC {source}]->(Tactic)
// (Mitigation)-[:MITIGATES {description, source}]->(Technique)
// (ThreatGroup)-[:USES {description, source}]->(Technique)
// (ThreatGroup)-[:USES {description, source}]->(Software)
// (Software)-[:USES {description, source}]->(Technique)
// (Campaign)-[:USES {description, source}]->(Technique)
// (Campaign)-[:USES {description, source}]->(Software)
// (Campaign)-[:ATTRIBUTED_TO {source}]->(ThreatGroup)
// (DetectionStrategy)-[:DETECTS {source}]->(Technique)
// (DetectionStrategy)-[:HAS_ANALYTIC {source}]->(Analytic)
// (Analytic)-[:READS_LOG {log_source, channel, source}]->(DataComponent)
//     The detection model as shipped in ATT&CK v20.1 (Enterprise, measured
//     2026-11-18): 706 live detection strategies carry all 706 `detects`
//     relationships, 1,773 analytics name their log sources per data
//     component, and all 38 data sources are deprecated. The older
//     Technique-[:DETECTED_BY]->DataComponent-[:COMPONENT_OF]->DataSource
//     path is gone upstream, so it is not rebuilt here; DataSource nodes stay
//     only as deprecated records (C4).
//
// ===========================================================================
// LAYER 5 -- DEFENCE, DETECTION AND CONTROLS  (mitre-d3fend, sigmahq, nist-oscal)
// ===========================================================================
//
// (:DefensiveTactic    {id, name, source})                       // Model, Harden, Detect, Isolate, Deceive, Evict, Restore
// (:DefensiveTechnique {id, name, definition, source})           // D3-*
// (:DigitalArtifact    {id, name, definition, source})           // d3f: artifact classes
// (:DetectionRule {id, title, description, status, level,        // id = Sigma rule UUID
//                  logsource_product, logsource_category,
//                  logsource_service, author, license, date,
//                  modified, collection, path, embedding, source})   // license = DRL-1.1; author kept per rule
// (:ControlFamily   {id, name, source})                          // AC, AU, CM, ...
// (:SecurityControl {id, title, family, is_enhancement, status,  // ac-2, ac-2.1; status = withdrawn when withdrawn
//                    baseline_low, baseline_moderate, baseline_high,
//                    source})
// (:CsfFunction    {id, name, source})                           // GV, ID, PR, DE, RS, RC
// (:CsfCategory    {id, name, source})                           // PR.AA
// (:CsfSubcategory {id, description, source})                    // PR.AA-01
//
// (DefensiveTechnique)-[:CHILD_OF {source}]->(DefensiveTechnique)
// (DefensiveTechnique)-[:IN_DEFENSIVE_TACTIC {source}]->(DefensiveTactic)
// (DigitalArtifact)-[:CHILD_OF {source}]->(DigitalArtifact)
// (DefensiveTechnique)-[:ACTS_ON {relation, source}]->(DigitalArtifact)     // relation = analyzes, hardens, isolates, ...
// (Technique)-[:INTERACTS_WITH {relation, source}]->(DigitalArtifact)       // relation = produces, accesses, modifies, ...
// (DefensiveTechnique)-[:COUNTERS {via_artifact, via_offensive_artifact, source}]->(Technique)
//     D3FEND infers this through a shared digital artifact and publishes the
//     result; `via_artifact` keeps the artifact so every COUNTERS edge can be
//     explained by the two ACTS_ON / INTERACTS_WITH edges behind it.
// (DetectionRule)-[:DETECTS {source}]->(Technique)               // from Sigma `attack.tNNNN` tags
// (DetectionRule)-[:DETECTS_VULN {source}]->(CVE)                // from Sigma `cve.YYYY-NNNN` tags
// (SecurityControl)-[:IN_FAMILY {source}]->(ControlFamily)
// (SecurityControl)-[:CHILD_OF {source}]->(SecurityControl)      // enhancement -> base control
// (SecurityControl)-[:IMPLEMENTED_BY {mapping, source}]->(DefensiveTechnique)  // D3FEND's 800-53 R5 mapping; mapping = D3FEND relation name
// (CsfCategory)-[:CHILD_OF {source}]->(CsfFunction)
// (CsfSubcategory)-[:CHILD_OF {source}]->(CsfCategory)
// (CsfSubcategory)-[:REFERENCES_CONTROL {source}]->(SecurityControl)  // NIST's informative references
//
// ===========================================================================
// LAYER 6 -- OpenSecOps-Twin, AND BYO-SBOM OVERLAYS  (opensecops-twin, overlay)
// ===========================================================================
//
// Synthetic and deterministic: a fixed seed regenerates the same 500 assets,
// so benchmark numbers are reproducible. Every node carries `overlay`:
// 'opensecops-twin' for the twin, or the project name a user gave when
// loading their own lockfile/SBOM (cybersec-kg#2). No real organisation's
// data is ever written here.
//
// (:SecurityZone  {id, name, trust_level, overlay, source})      // DMZ, K8s-Prod, IAM, Data-Crown-Jewels, OT-Gateway
// (:Asset {id, name, kind, criticality, is_crown_jewel,          // kind = service | host | database | k8s-node |
//          internet_exposed, owner_team, overlay, source})       //        ot-gateway | repository | internet
//     The twin adds one Asset {id: 'internet', kind: 'internet'}: where an attack path starts.
// (:NetworkFlow {id, port, protocol, misconfigured, overlay, source})   // misconfigured: a flow segmentation should forbid
// (:SBOMComponent {id, purl, name, version, ecosystem,
//                  overlay, source})
// (:RemediationAction {id, kind, cost_hours, disruption,         // kind = upgrade | patch | segment | control
//                      overlay, source})
//
// (Asset)-[:IN_ZONE {source}]->(SecurityZone)
// (Asset)-[:OPENS {source}]->(NetworkFlow)-[:REACHES {source}]->(Asset)
//     A flow is a node, not an edge, because a remediation can close it: the
//     attack-graph cut (OPT-06) picks flows and upgrades to remove, and only
//     nodes can be the target of CLOSES.
// (Asset)-[:RUNS {source}]->(SBOMComponent)
// (SBOMComponent)-[:DEPENDS_ON {scope, direct, source}]->(SBOMComponent)
// (SBOMComponent)-[:INSTANCE_OF {source}]->(Package)
// (SBOMComponent)-[:VULNERABLE_TO {range, source}]->(Advisory)
//     Computed at load time by matching the component version against the
//     OSV ranges on AFFECTED_BY. Deterministic; `range` records the match.
// (RemediationAction)-[:REMEDIATES {source}]->(Advisory)
// (RemediationAction)-[:APPLIES_TO {source}]->(SBOMComponent)
// (RemediationAction)-[:APPLIES_TO {source}]->(Asset)
// (RemediationAction)-[:CLOSES {source}]->(NetworkFlow)
// (RemediationAction)-[:IMPLEMENTS {source}]->(DefensiveTechnique)
//
// ===========================================================================
// DESIGN DECISIONS
// ===========================================================================
//
// 1. CVE -> CWE is HAS_WEAKNESS (the CVE has the weakness), not the README
//    draft's WEAKNESS_OF, which read backwards. The README diagram is updated
//    to match.
//
// 2. One graph for registry facts, a separate graph for literature. This
//    graph holds only the papers that mention a registry entry (OpenAlex
//    metadata) and the mention links (see 5); the research snapshot joins on
//    Paper.id. No text a model wrote (extracted methods, problems, results)
//    is written here.
//
// 3. Uncertainty is kept, not flattened: placeholder CWEs, rejected CVEs,
//    revoked ATT&CK objects and withdrawn controls stay in with their
//    `status`, and every bridge edge says who asserted it.
//
// 4. Vector embeddings are computed from registry text by a fixed, openly
//    licensed model (nomic-embed-text; its digest is recorded in
//    <build>/embeddings.meta.json). They encode the text and add no claims.
//
// 5. Paper -[:MENTIONS_*]-> links come from a text matcher (research kit),
//    not from a registry. Each says only that the paper mentions the entry,
//    and carries its provenance: source = 'research-kit-linker', `fields`
//    (where the match was found), `matched` (the registry term matched, the
//    only text stored), `match` (by id or by name) and `evidence`:
//    'paper-text' (title or abstract) or 'llm-extract' (found only in a
//    language model's extract of the paper). An 'llm-extract' link is a
//    weaker claim, not model-written text (principle 2), and it is kept and
//    marked rather than dropped (principle 3); WHERE r.evidence =
//    'paper-text' leaves it out.
//
// ===========================================================================
// UNIQUENESS (one per label; also drives edge-creation lookups)
// ===========================================================================
CREATE CONSTRAINT ON (n:Source) ASSERT n.id IS UNIQUE;
// layer 1: the standards themselves (etl/vocabularies.py)
CREATE CONSTRAINT ON (n:Vocabulary) ASSERT n.id IS UNIQUE;
// NIST CSF 2.0 (etl/sources/csf.py)
CREATE CONSTRAINT ON (n:CSFFunction) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:CSFCategory) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:CSFSubcategory) ASSERT n.id IS UNIQUE;
// OpenAlex works that mention an entry (etl/sources/research.py)
CREATE CONSTRAINT ON (n:Paper) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:Ecosystem) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:Package) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:PackageRelease) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:Advisory) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:CVE) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:Vendor) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:Product) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:CWE) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:CWEGrouping) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:CWEView) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:CAPEC) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:Tactic) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:Technique) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:Mitigation) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:ThreatGroup) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:Software) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:Campaign) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:DataSource) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:DetectionStrategy) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:Analytic) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:DataComponent) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:DefensiveTactic) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:DefensiveTechnique) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:DigitalArtifact) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:DetectionRule) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:ControlFamily) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:SecurityControl) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:CsfFunction) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:CsfCategory) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:CsfSubcategory) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:SecurityZone) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:Asset) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:NetworkFlow) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:SBOMComponent) ASSERT n.id IS UNIQUE;
CREATE CONSTRAINT ON (n:RemediationAction) ASSERT n.id IS UNIQUE;

// ===========================================================================
// LOOKUP INDEXES (by name, as people search)
// ===========================================================================
CREATE INDEX ON :Package(name);
CREATE INDEX ON :Product(name);
CREATE INDEX ON :Vendor(name);
CREATE INDEX ON :Technique(name);
CREATE INDEX ON :ThreatGroup(name);
CREATE INDEX ON :Software(name);
CREATE INDEX ON :SBOMComponent(purl);

// ===========================================================================
// FULL-TEXT AND VECTOR INDEXES
// ===========================================================================
// Vector dimensions follow the embedding model (etl/embed.py): nomic-embed-text,
// 768 dimensions, Apache-2.0, served by a local Ollama. etl.embed refuses a
// vector of any other length, and <build>/embeddings.meta.json records the
// model, its digest and `dimensions`: change the model, that constant and these
// five statements together. Documents are embedded with the prefix
// "search_document: " and questions with "search_query: " (the model's task
// prefixes); search with a vector made the same way.
//
// Migration: these indexes were declared with 384 dimensions before the
// embeddings existed, so a graph loaded under that schema has no `embedding`
// property to keep: load a snapshot built with this file into a fresh engine.
//
// Only CVEs in CISA KEV carry an embedding: cve_vec (and semantic_search over
// CVE) searches the exploited CVEs, not all of NVD.
CREATE FULLTEXT INDEX cve_text FOR (c:CVE) ON EACH [c.description];
CREATE FULLTEXT INDEX rule_text FOR (r:DetectionRule) ON EACH [r.title, r.description];
CREATE VECTOR INDEX cve_vec FOR (c:CVE) ON (c.embedding) OPTIONS {dimensions: 768, similarity: 'cosine'};
CREATE VECTOR INDEX cwe_vec FOR (w:CWE) ON (w.embedding) OPTIONS {dimensions: 768, similarity: 'cosine'};
CREATE VECTOR INDEX capec_vec FOR (p:CAPEC) ON (p.embedding) OPTIONS {dimensions: 768, similarity: 'cosine'};
CREATE VECTOR INDEX technique_vec FOR (t:Technique) ON (t.embedding) OPTIONS {dimensions: 768, similarity: 'cosine'};
CREATE VECTOR INDEX rule_vec FOR (r:DetectionRule) ON (r.embedding) OPTIONS {dimensions: 768, similarity: 'cosine'};

// ===========================================================================
// AFTER LOAD -- run once the data is in, never before
// ===========================================================================
// HIERARCHY INDEX (OEH) -- one index over every CHILD_OF taxonomy (C5).
// Measured on samyama 1.14.0 (2026-11-16): created on an empty graph it stays
// at 0 nodes and reports stale = true after edges are added; created after the
// load it covers every CHILD_OF node. The loader runs everything below this
// marker only after the import finishes.
// @after-load
CREATE HIERARCHY INDEX taxonomy ON ()-[:CHILD_OF]->();
