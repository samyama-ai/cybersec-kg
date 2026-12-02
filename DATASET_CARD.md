# Dataset Card for `cybersec-kg`

## Dataset Summary

A property graph that joins thirteen open sources (the table below), from an
open-source package to the vulnerabilities in it, the weaknesses behind
them, the attack patterns and ATT&CK techniques that use those weaknesses,
and the defences, detection rules and NIST controls against those
techniques. A synthetic enterprise (`OpenSecOps-Twin`) is included so that
attack-path and remediation questions have a network to run on, and 417
research papers are linked to the weaknesses, attack patterns, techniques
and CVEs they mention.

The build of 2026-11-26, with the research layer, has 1,214,925 nodes and
2,953,571 edges. It has 39 node labels: the 38 primary labels counted in
[docs/schema.md](docs/schema.md) (generated from the same build), and
`SubTechnique`, a second label that 570 of the `Technique` nodes also carry.
It has 43 edge types. It is distributed two ways: as the release snapshot of
that build (`.sgsnap`, 154 MB, with the vectors, constraints and indexes; see
[Prebuilt snapshot](#prebuilt-snapshot)), and as the pipeline that rebuilds
it from the sources. The pipeline can also write the graph as Turtle
(`etl.rdf`, below).

Against the 2026-11-25 build (1,214,277 nodes, 2,951,965 edges, 35 labels, 37
edge types), the NIST CSF 2.0 layer adds 227 nodes and 1,094 edges:

- nodes: 225 CSF nodes (6 functions, 34 categories, 185 subcategories), the
  `nist-cprt` `Source` and the `nist-csf-2` `Vocabulary`;
- edges: 738 `REFERENCES_CONTROL`, 219 `CHILD_OF` (one per category and
  subcategory), 135 `WITHDRAWN_TO`, and the vocabulary's `READ_FROM` and
  `LINKS_TO` (to SP 800-53);
- labels `CSFFunction`, `CSFCategory`, `CSFSubcategory`; edge types
  `REFERENCES_CONTROL`, `WITHDRAWN_TO`.

The research layer then adds 421 nodes and 512 edges (from 1,214,504 nodes
and 2,953,059 edges without it, the same build otherwise):

- nodes: 417 `Paper`, 2 `Source` (`openalex`, `research-kit-linker`) and 2
  `Vocabulary` (`openalex`, `research-kit-links`);
- edges: 506 `MENTIONS_*` (307 `MENTIONS_CWE`, 139 `MENTIONS_CAPEC`, 57
  `MENTIONS_TECHNIQUE`, 3 `MENTIONS_CVE`), the 2 new vocabularies' `READ_FROM`
  and 4 more `LINKS_TO` between vocabularies (13 -> 17);
- the label `Paper` and the four `MENTIONS_*` edge types.

## Supported Tasks

- **Supply-chain triage:** which installed package versions are affected by
  which advisories, which of those are actively exploited (KEV) or likely to
  be (EPSS), and through which dependency path (`etl.overlay`).
- **Chain coverage measurement:** how often each registry-to-registry link
  holds (`etl.audit`, results in [docs/bridge-audit.md](docs/bridge-audit.md)).
- **Threat and defence analysis:** techniques reachable from a CVE, the
  D3FEND defences and Sigma rules against them, and the NIST controls behind
  those defences.
- **Attack paths and remediation** on the synthetic twin.
- **Question answering over a graph**, with a verified question catalog that
  includes unanswerable questions.

## Languages

English (registry text as published).

## Real vs. synthetic

### Real — thirteen public sources

One row per source. The graph has 15 `Source` nodes: these 13 (NIST OSCAL,
`nist-oscal`, is one source for both the SP 800-53 and the CSF 2.0 rows; the
CSF 2.0 references are a second NIST source, `nist-cprt`), the research
kit's linker output (`research-kit-linker`) and the synthetic twin.

| Source | Version read | What it contributes |
|---|---|---|
| OSV (PyPI, crates.io, npm, Maven, Go) | dumps retrieved 2026-11-18 | 279,755 advisories (236,607 malicious-package reports), 248,637 packages |
| NIST NVD JSON 2.0 | feeds 2002-2026 | 427,567 CVEs, 173,526 products, 36,712 vendors |
| CISA KEV | 2026.11.17 | 1,782 actively exploited CVEs (`in_kev`) |
| FIRST EPSS | model v2026.06.15, scores of 2026-11-17 | exploitation probability for 407,165 CVEs |
| MITRE CWE | 5.0 | 986 weaknesses, 431 groupings, 62 views |
| MITRE CAPEC | 3.9 | 615 attack patterns |
| MITRE ATT&CK | 20.1 (Enterprise, Mobile, ICS) | 1,158 techniques, 197 groups, 976 software, 62 campaigns, detection strategies |
| MITRE D3FEND | 1.6.0 | 497 defensive techniques, 904 digital artifacts |
| SigmaHQ | rules retrieved 2026-11-18 | 3,955 detection rules |
| NIST SP 800-53 Rev 5 | OSCAL 5.2.0 | 1,196 controls in 20 families, with baselines |
| NIST CSF 2.0 | OSCAL catalog 1.2.1; references from the CSF 2.0 Reference Tool export (retrieved 2026-11-26) | 6 functions, 34 categories, 185 subcategories (106 active, 79 withdrawn); 738 subcategory -> SP 800-53 references |
| CTID Mappings Explorer | KEV 2025-07-28 and SP 800-53 Rev 5, written against ATT&CK 16.1 (the graph's ATT&CK is 20.1; each edge records `attack_version` 16.1) | 1,222 KEV CVE -> technique and 5,264 control -> technique mappings; every technique they name is in ATT&CK 20.1, but 6 and 173 of them point at techniques 20.1 has revoked (3 and 15 techniques) |
| OpenAlex (via samyama-research-kit) | research run `cybersec` of 2026-11-19, linker 6c114ea | 417 papers (of 4,826 in the run) with 506 links to the CWE (307), CAPEC (139), technique (57) or CVE (3) they mention; metadata cleaned as described under Known limitations |

Exact files, URLs, retrieval times and SHA-256 digests are written to
`raw/manifest.json` by `etl.download_data`, and copied into the graph as
`Source` nodes.

NIST CSF 2.0 in detail. The tree (nodes, text, status) comes from the OSCAL
catalog (`nist-oscal`, public domain / `CC0-1.0`); the links to SP 800-53 come
from the CSF 2.0 Reference Tool export (`nist-cprt`, US Public Domain,
17 U.S.C. § 105), of which only the SP 800-53 lines on subcategory rows are
read; references on function and category rows are not linked, and the build
counts them in a warning. The export is not a versioned release and NIST labels
it user-generated from the tool, so a later download can differ; the SHA-256 in
the manifest identifies the file this build read. "Withdrawn" categories and
subcategories are CSF 1.1 entries that CSF 2.0 withdrew. They are kept, with
`status: "withdrawn"` and, where NIST says where they went, `WITHDRAWN_TO`
edges (`how`: `moved_to` or `incorporated_into`), so a mapping written against
CSF 1.1 still resolves; "active" is every other entry.

### Synthetic

`OpenSecOps-Twin` (`etl/twin.py`, seed 20261116): 500 assets (services,
Kubernetes nodes, databases, OT gateways, hosts) in 5 security zones plus
the internet, 1,633 network flows of which 8 are deliberately misconfigured,
2,421 installed components that are real package versions from OSV (822 of
them affected by an advisory), and 830 remediation actions with a cost in
hours and a disruption level. Every twin node has `source:
"opensecops-twin"`.

## How the numbers were produced

Every count in this card and in [docs/schema.md](docs/schema.md) comes from
`build-full/summary.json` and the build files of 2026-11-24, and was checked
against the engine after loading: the loaded node and edge counts equal the
build's.

## Dataset Structure

### Node labels and edge types

See [docs/schema.md](docs/schema.md), generated from the build by
`python -m etl.schema_doc`.

### Files

| File | What it is |
|---|---|
| `build/nodes.jsonl` | one node per line: `{"labels": [...], "props": {...}}` |
| `build/edges.jsonl` | one edge per line: `{"src": [label, id], "rel": ..., "dst": [label, id], "props": {...}}` |
| `build/summary.json` | per-source versions and counts, per-label and per-type counts, dropped dangling edges |
| `build/dangling.jsonl` | edges whose endpoint is not in the graph (96 in the full build), kept for inspection |

### Prebuilt snapshot

The release snapshot is the 2026-11-26 build with the research layer
(1,214,925 nodes, 2,953,571 edges), its 8,496 vectors, and the schema's 41
uniqueness constraints and indexes, written by `python -m etl.snapshot --via`
(import into an empty engine, apply the schema, export). It is 154,386,385
bytes (154 MB). It was rebuilt on 2026-12-01 from the file of 2026-11-26,
with the same nodes, edges and properties: that file lacked the uniqueness
constraints on `Ecosystem`, `CSFFunction` and `CSFCategory`, because the
loader then let a trailing `//` comment swallow the next schema statement.
Imported into a fresh 1.15.0 engine on a laptop, it takes about 60 s
(measured 2026-12-01); `python -m etl.loader --snapshot` imports it and
applies the schema.

The 119 MB and 40 s quoted elsewhere for the 2026-11-25 build (before the
CSF 2.0 layer) are of a snapshot written by plain `python -m etl.snapshot`,
which carries no indexes; they are not figures of the release file.

### RDF (Turtle)

No Turtle file is distributed; it is written from a build:
`python -m etl.rdf --build build` writes `build/cybersec-kg.ttl.gz` (the whole
graph: 14.2M triples, 93 MB gzipped, measured on 2026-11-26) and
`build/cybersec-kg.report.json` beside it; `--only-knowledge` writes
`build/cybersec-kg-knowledge.ttl.gz` without the NVD and OSV inventories.
Nodes, labels, node properties and edges are carried; node embeddings, nested
values and edge properties are not, and the report counts what was left out.

## Dataset Creation

### Curation rationale

These registries describe one causal chain but are published separately,
in different formats, on different schedules, by different organisations.
Joining them is what lets a question cross from a package to a control.
Only sources cleared for redistribution are used ([PROVENANCE.md](PROVENANCE.md)).

### Generation

`etl.download_data` fetches each source and records its digest; `etl.build`
reads only those files. The build is deterministic: the same raw files give
byte-identical output. Ids are the upstream ones, deprecated and revoked
entries are kept with a `status`, every edge carries the `source` that
asserts it, and where two registries both assert a link the edge records
`asserted_by`. The build fails on a cycle in `CHILD_OF`.

### Annotations

None by hand. Two kinds of edge are inferred and marked as such:
`COUNTERS` (a D3FEND defence acts on the artifact an ATT&CK technique
interacts with, or a more general kind of it, recorded in `via_artifact` /
`via_offensive_artifact`), and the twin's `VULNERABLE_TO`, which applies
the advisory's version ranges to the installed version.

### Personal and sensitive information

None beyond what the registries publish: advisory and rule authors' names
as they appear upstream (Sigma rules keep their `author` field under DRL
1.1). No customer data, telemetry or commercial threat intelligence.

## Considerations for Using the Data

### Intended uses

Research on security knowledge graphs, supply-chain triage, measuring
registry coverage, demonstrating graph queries and question answering.

### Out-of-scope uses

The twin is not a model of any real organisation; findings on it say
nothing about a real network. The graph is not a vulnerability scanner of
record: OSV and NVD lag and disagree, and a version absent from an
advisory's ranges is not proof of safety.

### Not in this dataset, by decision

- ISO/IEC 27001/27002 and CIS Benchmark text (not redistributable).
- Commercial threat-intelligence feeds and any customer data.
- Text written by a language model: none is included. The research run's
  extracted methods, problems and results stay in its own snapshot. What a
  model's reading did contribute is the location of 155 of the 506 paper
  links: the registry term was found in a model's extract of the paper, not
  in its title or abstract. Those links are kept, marked `evidence:
  "llm-extract"`, and store only the registry term that matched. Every
  link carries one of the two values (`paper-text` or `llm-extract`), so
  testing the link's own property leaves them out, for example
  `MATCH (p:Paper)-[r:MENTIONS_CWE]->(w:CWE) WHERE r.evidence = 'paper-text'`.

### Known limitations

- CAPEC was last released in January 2023; 49 of its 306 links to ATT&CK
  point at techniques ATT&CK has since revoked or deprecated.
- D3FEND `COUNTERS` uses only the relations each technique states itself,
  so defence coverage is a floor.
- Only five OSV ecosystems are loaded (PyPI, crates.io, npm, Maven, Go).
- Vector embeddings (`embedding`, 768 dimensions, `nomic-embed-text`,
  computed from registry text by `etl/embed.py`; model digest in
  `<build>/embeddings.meta.json`) are on 8,496 nodes: the 1,782 KEV CVEs,
  986 CWEs, 615 CAPEC patterns, 1,158 ATT&CK techniques and 3,955 Sigma
  rules. Other CVEs have none, so semantic search over CVEs finds only KEV
  ones. The vectors are in the snapshot, not in git.
- Paper links are text matches: on a seeded sample of 50, 43 were right.
  A link says a paper mentions the entry, not what it says about it. No
  paper in the run names a KEV CVE; papers reach KEV CVEs through their
  weakness (mostly memory-corruption CWEs), which is topical, not specific.
- Paper metadata is OpenAlex's, as the run fetched it on 2026-11-19, cleaned
  field by field by `etl/sources/research_clean.py` when `data/research/` is
  exported; `meta.json` counts each rule. Titles: 11 cleaned (trailing full
  stops, a space before a colon or none after it, an emoji, a "[Dataset/Tool
  Paper]" or "- Technical report" tag). Venues: 87 records named the
  repository that hosts the copy (arXiv, Zenodo, Figshare, HAL, university
  portals); that name is now in `repository`, and `venue` holds the real
  venue for 17 of them (the one OpenAlex lists among the work's own
  locations) and is empty for the other 70. Corrections with their evidence
  are in `data/research/corrections.jsonl`: the 2 records without a year or
  venue (USENIX Security 2011 and 2012), a year 2027 that was after the run
  (2026, the deposit date), a dataset DOI on an arXiv paper, and a software
  deposit typed as a paper. 8 records are research artifacts (code or data),
  typed `artifact`, with OpenAlex's type in `openalex_type`. One `oa_url`
  was the DOI of another record of the same work; it is now the record's
  own arXiv PDF. `oa_url` is otherwise OpenAlex's best open-access location
  and can be a personal mirror or a catalogue page. `cited_by` is the count
  on the run's date.
- Known duplicates and off-topic papers, kept in this release so that the
  node and edge counts stay those of 2026-11-26, and to be removed in the
  next release:
  - **9 duplicates**, marked `duplicate_of` (the id of the record kept as
    the work): the same work under another OpenAlex id, as a preprint, a
    repository copy or an extended report. They carry 10 of the 506 links.
    `WHERE p.duplicate_of IS NULL` counts each work once. "SoK: Eternal War
    in Memory" (S&P 2013) and "Eternal War in Memory" (IEEE S&P magazine,
    2014) are kept as two works: two publications.
  - **12 off-topic papers**, marked `off_topic: true`, each linked once (12
    links, 11 of them on paper text): the 81 papers whose OpenAlex primary
    topic is not a security topic were read by hand, and these 12 are not
    about security. The linker matched a word with another meaning there:
    "CSS" (computational social science, and an abbreviation in a
    laser-processing paper), "stack overflow" (the Q&A
    site, three times), "phi" (the Xeon Phi), "generate content" (an LLM
    hallucination survey), "process control", "location tracking" (radio
    positioning), "buffer overflow" (a router buffer), "memory safety"
    (persistent memory), "quadratic complexity". The reasons are in
    `OFF_TOPIC` in `research_clean.py`. `WHERE p.off_topic IS NULL` leaves
    them out.
- The release snapshot of 2026-11-26 carries the paper metadata as the run
  fetched it: no cleaning and none of the properties above (`repository`,
  `duplicate_of`, `off_topic`, `openalex_type`). A build from this
  repository carries the cleaned metadata, with the same nodes and edges.
- The Turtle export loses edge provenance: edge properties are not carried,
  so in RDF an edge does not say which source asserts it (`source`,
  `asserted_by`) or record its other properties. A node's `source` is
  carried. Use the snapshot or the JSONL where edge provenance matters.

### Biases

The registries cover what their maintainers and contributors chose to
record: widely used software, English-language sources and vulnerabilities
that were reported. Absence of a link is often absence of a record, not
evidence that no link exists.

## Validation

- `pytest`: unit tests for every reader, the version-range checker, the
  overlay and the twin.
- Loading checks: node and edge counts after loading equal the build's
  (`etl.delta`, `etl.snapshot`).
- The bridge-coverage audit re-asks its key numbers in Cypher against a
  loaded graph (`python -m etl.audit --check URL`).

## Freshness

Every source above is updated upstream (NVD, KEV, EPSS and OSV daily; ATT&CK
twice a year; CWE and D3FEND a few times a year). This build reflects the
versions in the table; re-running `etl.download_data` and `etl.build` picks
up new releases. No automatic refresh is scheduled yet.

## Licensing

Code: Apache-2.0. Data: each source's own terms, all permitting
redistribution; [PROVENANCE.md](PROVENANCE.md) lists each licence and the
credit line used. The US public-domain sources (NVD, CISA KEV, NIST OSCAL,
the NIST CSF 2.0 Reference Tool export) and the CC0 one (OpenAlex) ask for
no attribution and are credited anyway; the others require it. Added in
this release: the CTID Mappings Explorer (Apache-2.0), the NIST CSF 2.0
Reference Tool export (US public domain), OpenAlex paper metadata (CC0-1.0)
and the research kit's paper-to-entry links (Apache-2.0).

## Citation

See [CITATION.cff](CITATION.cff).

## Contact

Open an issue in this repository.
