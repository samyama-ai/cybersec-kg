# Ontology, taxonomies, standards and coding systems

| Document | Covers |
|---|---|
| [`schema.md`](schema.md) | Every label and edge type with counts and properties, generated from the build. |
| [`bridge-audit.md`](bridge-audit.md) | How far each link between registries actually holds. |
| [`engine-notes.md`](engine-notes.md) | What building the KG measured about the engine. |
| **this file** | What each relationship connects, the seven taxonomy trees, and the standards and coding systems the graph is built on. |

The same vocabularies are catalogued, with licences and usage, in
Samyama's ontology catalogue (domain `security`), which also records the
links between them, who publishes each, and how much of each link holds.

All figures: build of 2026-11-24 (sources retrieved 2026-11-18), measured on
Samyama Graph 1.15.0.

## 1. Ontology

The graph has seven data layers and a standards layer above them. Each label belongs to exactly one, and every edge
between layers is published by one of the registries (or, where marked,
inferred from them).

| Layer | Labels | Source |
|---|---|---|
| Supply chain | `Ecosystem`, `Package`, `PackageRelease`, `Advisory` | OSV |
| Vulnerabilities | `CVE`, `Product`, `Vendor` | NVD, CISA KEV, FIRST EPSS |
| Weaknesses and attack patterns | `CWE`, `CWEGrouping`, `CWEView`, `CAPEC` | MITRE CWE, CAPEC |
| Adversary behaviour | `Tactic`, `Technique` (+`SubTechnique`), `ThreatGroup`, `Software`, `Campaign`, `Mitigation`, `DetectionStrategy`, `Analytic`, `DataComponent`, `DataSource` | MITRE ATT&CK |
| Defence, detection, controls | `DefensiveTactic`, `DefensiveTechnique`, `DigitalArtifact`, `DetectionRule`, `SecurityControl`, `ControlFamily`, `CSFFunction`, `CSFCategory`, `CSFSubcategory` | MITRE D3FEND, SigmaHQ, NIST SP 800-53, NIST CSF 2.0 |
| Synthetic enterprise | `Asset`, `SecurityZone`, `NetworkFlow`, `SBOMComponent`, `RemediationAction` | `OpenSecOps-Twin` (generated) |
| Research papers | `Paper` | OpenAlex metadata; `MENTIONS_*` links from the samyama-research-kit linker (text matches, marked by `evidence`) |
| Standards layer | `Vocabulary`, `Source` | the catalog of the vocabularies above (samyama-ontologies), and the files each was read from |

Direct mappings from the Center for Threat-Informed Defense (Mappings
Explorer, Apache-2.0) add `CVE-[:MAPS_TO_TECHNIQUE]->Technique` for 424 KEV
CVEs (with CTID's role: exploitation technique, primary or secondary impact)
and `SecurityControl-[:MITIGATES]->Technique` from NIST SP 800-53 Rev 5. They
are told apart from CAPEC's and ATT&CK's own edges of the same type by
`source: ctid-mappings`.

### The standards layer in the graph

Each vocabulary is a `Vocabulary` node (id as in samyama-ontologies, kind,
publisher, licence, version read, labels it defines), linked to its `Source`
with `READ_FROM`. Each published link between two vocabularies is a
`Vocabulary-[:LINKS_TO]->Vocabulary` edge carrying who asserts it, the
relationship it becomes, its edge count, and how many nodes on each side take
part, all counted from the same build:

```cypher
MATCH (a:Vocabulary)-[l:LINKS_TO]->(b:Vocabulary)
RETURN a.id, b.id, l.relationship, l.edges, l.from_nodes, l.from_total, l.to_nodes, l.to_total
```

Inferred edges: `COUNTERS` (D3FEND defence to ATT&CK technique, through a shared
or more specific digital artifact), the twin's `VULNERABLE_TO` (an installed
version inside an advisory's ranges), and the paper links `MENTIONS_CWE`,
`MENTIONS_CAPEC`, `MENTIONS_TECHNIQUE`, `MENTIONS_CVE` (a registry id or
official name found in the paper's title or abstract, `evidence: paper-text`,
or in a language model's extract of it, `evidence: llm-extract`). Everything
else is read as published.

### 1.1 What each relationship connects

| From | Relationship | To | Edges |
|---|---|---|---:|
| `CVE` | `AFFECTS_PRODUCT` | `Product` | 1,538,015 |
| `CVE` | `HAS_WEAKNESS` | `CWE` | 439,802 |
| `Advisory` | `HAS_WEAKNESS` | `CWE` | 34,793 |
| `CVE` | `HAS_WEAKNESS` | `CWEGrouping` | 14,461 |
| `Package` | `AFFECTED_BY` | `Advisory` | 287,362 |
| `Package` | `IN_ECOSYSTEM` | `Ecosystem` | 248,637 |
| `Product` | `MADE_BY` | `Vendor` | 173,526 |
| `Advisory` | `FIXED_IN` | `PackageRelease` | 59,706 |
| `Advisory` | `ALIASES` | `CVE` | 39,166 |
| `PackageRelease` | `RELEASE_OF` | `Package` | 27,816 |
| `Software` | `USES` | `Technique` | 13,243 |
| `ThreatGroup` | `USES` | `Technique` | 4,889 |
| `Campaign` | `USES` | `Technique` | 1,351 |
| `ThreatGroup` | `USES` | `Software` | 1,180 |
| `Campaign` | `USES` | `Software` | 177 |
| `RemediationAction` | `REMEDIATES` | `Advisory` | 8,743 |
| `SBOMComponent` | `VULNERABLE_TO` | `Advisory` | 8,743 |
| `DetectionRule` | `DETECTS` | `Technique` | 4,742 |
| `DetectionStrategy` | `DETECTS` | `Technique` | 935 |
| `Analytic` | `READS_LOG` | `DataComponent` | 5,233 |
| `CWE` | `MEMBER_OF` | `CWEGrouping` | 4,242 |
| `CWE` | `MEMBER_OF` | `CWEView` | 491 |
| `CWEGrouping` | `MEMBER_OF` | `CWEView` | 322 |
| `CWEGrouping` | `MEMBER_OF` | `CWEGrouping` | 108 |
| `CWE` | `CHILD_OF` | `CWE` | 1,106 |
| `DigitalArtifact` | `CHILD_OF` | `DigitalArtifact` | 984 |
| `SecurityControl` | `CHILD_OF` | `SecurityControl` | 872 |
| `Technique` | `CHILD_OF` | `Technique` | 554 |
| `CAPEC` | `CHILD_OF` | `CAPEC` | 533 |
| `DefensiveTechnique` | `CHILD_OF` | `DefensiveTechnique` | 467 |
| `DefensiveTechnique` | `COUNTERS` | `Technique` | 3,927 |
| `SBOMComponent` | `INSTANCE_OF` | `Package` | 2,421 |
| `Asset` | `RUNS` | `SBOMComponent` | 2,421 |
| `DetectionStrategy` | `HAS_ANALYTIC` | `Analytic` | 2,284 |
| `Mitigation` | `MITIGATES` | `Technique` | 2,068 |
| `Asset` | `OPENS` | `NetworkFlow` | 1,633 |
| `NetworkFlow` | `REACHES` | `Asset` | 1,633 |
| `Technique` | `IN_TACTIC` | `Tactic` | 1,449 |
| `CWE` | `EXPLOITED_BY` | `CAPEC` | 1,212 |
| `SecurityControl` | `IN_FAMILY` | `ControlFamily` | 1,196 |
| `RemediationAction` | `APPLIES_TO` | `SBOMComponent` | 822 |
| `Technique` | `INTERACTS_WITH` | `DigitalArtifact` | 648 |
| `Asset` | `IN_ZONE` | `SecurityZone` | 500 |
| `CAPEC` | `MAPS_TO_TECHNIQUE` | `Technique` | 307 |
| `DefensiveTechnique` | `ACTS_ON` | `DigitalArtifact` | 252 |
| `DetectionRule` | `DETECTS_VULN` | `CVE` | 231 |
| `SecurityControl` | `IMPLEMENTED_BY` | `DefensiveTechnique` | 180 |
| `DefensiveTechnique` | `IN_DEFENSIVE_TACTIC` | `DefensiveTactic` | 32 |
| `Campaign` | `ATTRIBUTED_TO` | `ThreatGroup` | 27 |
| `RemediationAction` | `CLOSES` | `NetworkFlow` | 8 |

## 2. Taxonomy trees

All seven trees use one relationship, `CHILD_OF` (child to parent). Measured:

| Tree | Nodes with children | Leaves | Deepest path | Nodes with more than one parent |
|---|---:|---:|---:|---:|
| CWE weaknesses (Pillar > Class > Base > Variant) | 11 | 692 | 5 | 152 (up to 3 parents) |
| CAPEC attack patterns | 53 | 404 | 3 | 25 |
| ATT&CK technique > sub-technique | 139 | 554 | 1 | 0 |
| D3FEND defensive techniques | 33 | 355 | 6 | 3 |
| D3FEND digital artifacts (one root, `DigitalArtifact`) | 1 | 608 | 9 | 72 |
| NIST SP 800-53 control > enhancement | 183 | 872 | 1 | 0 |
| NIST CSF 2.0 function > category > subcategory (build of 2026-11-26) | 40 | 185 | 2 | 0 |

The CSF 2.0 row counts more than CSF 2.0 publishes (22 categories, 106
subcategories) because the tree keeps the CSF 1.1 entries that CSF 2.0
withdrew: its 40 nodes with children are the 6 functions and 34 categories
(22 active, 12 withdrawn), and its 185 leaves are the subcategories (106
active, 79 withdrawn). Withdrawn entries carry `status: "withdrawn"` and,
where NIST says where they went, a `WITHDRAWN_TO` edge.

CWE abstraction levels: 10 pillars, 131 classes, 536 bases, 300 variants, 7
compounds. Besides `CHILD_OF`, CWE groups weaknesses with `MEMBER_OF` into
431 groupings (called categories before CWE 5.0) and 62 views; ATT&CK places
techniques in tactics with `IN_TACTIC`; D3FEND places top-level defences in
its 7 tactics (Model, Harden, Detect, Isolate, Deceive, Evict, Restore) with
`IN_DEFENSIVE_TACTIC`; NIST places controls in 20 families with `IN_FAMILY`.

Because 252 nodes have more than one parent, the combined `CHILD_OF` poset is
a DAG rather than a forest, which is why the engine's hierarchy index declines
it (`engine-notes.md`, item 4).

## 3. Standards and coding systems

| Identifier | Format, as stored in `id` | Standard | Licence |
|---|---|---|---|
| CVE | `CVE-2021-44228` | CVE (MITRE / CVE Program) | public |
| CWE | `CWE-79`; NVD placeholders `NVD-CWE-noinfo`, `NVD-CWE-Other` | CWE 5.0 | MITRE terms of use |
| CAPEC | `CAPEC-66` | CAPEC 3.9 | MITRE terms of use |
| ATT&CK | `T1059`, `T1059.001`; tactics `TA0001` | ATT&CK 20.1, STIX 2.1 | ATT&CK terms of use |
| D3FEND | `D3-NTA`; artifacts by class name; shared ids as `D3A-XX/<Class>` | D3FEND 1.6.0 (OWL / JSON-LD) | MIT |
| NIST control | `ac-2`, `ac-2.1` (OSCAL ids); label `AC-02` | SP 800-53 Rev 5, OSCAL 5.2.0 | public domain / CC0 |
| Package | purl without version: `pkg:npm/lodash`, `pkg:pypi/pillow` (PEP 503 names) | Package URL | MIT (spec) |
| Installed component | purl with version: `pkg:npm/lodash@4.17.20` | Package URL | MIT (spec) |
| Advisory | `GHSA-...`, `PYSEC-...`, `RUSTSEC-...`, `GO-...`, malicious packages `MAL-...` | OSV schema | Apache-2.0 (schema) |
| Product | NVD CPE 2.3 vendor:product | CPE 2.3 | public |
| Detection rule | rule UUID | Sigma | rules DRL 1.1 |
| Severity and exploitability | `cvss_v31_*`, `cvss_v40_*`, `epss_score`, `in_kev` | CVSS 3.1 / 4.0, EPSS, KEV | public / FIRST attribution |
| CSF 2.0 | functions `GV`, categories `GV.OC`, subcategories `GV.OC-01`; withdrawn ones kept with `WITHDRAWN_TO`; `CSFSubcategory-[:REFERENCES_CONTROL {revisions}]->SecurityControl` | NIST CSF 2.0 (OSCAL 1.2.1; references from the CSF 2.0 Reference Tool) | public domain |
| CTID mapping | `CVE-[:MAPS_TO_TECHNIQUE {mapping_types, capability_groups}]->Technique`; `SecurityControl-[:MITIGATES]->Technique` | Mappings Explorer (KEV 2025-07-28, SP 800-53 Rev 5, on ATT&CK 16.1) | Apache-2.0 |
| Paper | OpenAlex work id `W4388886073`, with `doi` | OpenAlex | CC0 |
| Lockfiles and SBOMs read by the overlay | package-lock.json, Cargo.lock, uv.lock, CycloneDX JSON, SPDX 2.x JSON | CycloneDX (ECMA-424), SPDX (ISO/IEC 5962) | Apache-2.0; Community-Spec-1.0 |

Catalogued as candidates in samyama-ontologies but not loaded: OCSF, the
Unified Cyber Ontology (UCO) and CSAF 2.0 / VEX.
