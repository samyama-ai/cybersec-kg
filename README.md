# Cybersecurity Knowledge Graph

**From a package in your lockfile to the bug in it, the weakness behind the
bug, the attacks that use it, and the defences, detections and controls
against them: thirteen open sources and a synthetic enterprise in one graph.**

The release of 2026-11-26 has 1,214,925 nodes and 2,953,571 edges, the
research papers included (counts per label and edge type in
[docs/schema.md](docs/schema.md)).

![Cybersecurity KG demo](demo/cybersec-kg.gif)

> Part of the **Samyama** ecosystem — loaded into and queried via the graph engine at [samyama-ai/samyama-graph](https://github.com/samyama-ai/samyama-graph).
> This repo holds the loader and source-data specifics for the KG.

<a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache_2.0-blue" alt="License"></a>

---

We loaded OSV, NVD, CISA KEV, FIRST EPSS, CWE, CAPEC, ATT&CK, D3FEND,
SigmaHQ and NIST SP 800-53 into one graph, then asked:

> *"Which open-source packages carry the most vulnerabilities that are being exploited right now?"*

```cypher
MATCH (p:Package)-[:AFFECTED_BY]->(:Advisory)-[:ALIASES]->(c:CVE)
WHERE c.in_kev = true
RETURN p.id AS package, count(DISTINCT c) AS exploited_cves
ORDER BY exploited_cves DESC, package LIMIT 5
```

| package | exploited_cves |
|---|---:|
| `pkg:maven/org.apache.struts/struts2-core` | 6 |
| `pkg:maven/org.apache.tomcat.embed/tomcat-embed-core` | 5 |
| `pkg:pypi/langflow` | 5 |
| `pkg:maven/org.jenkins-ci.main/jenkins-core` | 4 |
| `pkg:maven/org.apache.tomcat/tomcat-catalina` | 3 |

**One query across three sources** (OSV for packages, NVD for CVEs, CISA KEV
for "exploited"), 0.18 s on a laptop. With `LIMIT 10` it is catalog entry
`sc03` in [`benchmarks/`](benchmarks/README.md), whose answer `samyama verify`
checks against the released snapshot. Powered by [Samyama Graph](https://github.com/samyama-ai/samyama-graph).

---

## The question this exists to answer

Security data describes one chain, but each link lives in a different
registry, run by a different organisation, on a different release cycle:

```mermaid
flowchart LR
    P["Package<br/>(OSV)"] -->|AFFECTED_BY| A["Advisory<br/>(OSV)"]
    A -->|ALIASES| V["CVE<br/>(NVD + KEV + EPSS)"]
    V -->|HAS_WEAKNESS| W["Weakness<br/>(CWE)"]
    W -->|EXPLOITED_BY| C["Attack pattern<br/>(CAPEC)"]
    C -->|MAPS_TO_TECHNIQUE| T["Technique<br/>(ATT&CK)"]
    D["Defence<br/>(D3FEND)"] -->|COUNTERS| T
    R["Detection rule<br/>(Sigma)"] -->|DETECTS| T
    N["Control<br/>(NIST SP 800-53)"] -->|IMPLEMENTED_BY| D
```

In one graph the chain can be walked end to end, and, just as important,
measured: how often each link actually holds. The [bridge-coverage
audit](docs/bridge-audit.md) does that. For example, 89.2% of actively
exploited CVEs reach a NIST control through the whole chain when CWE
ancestors are used, but only 27.2% through the CVE's own weakness; and one
CAPEC-to-ATT&CK link in six points at a technique ATT&CK has since revoked
or deprecated.

## What is in it

| Layer | Source (version read) | Main labels |
|---|---|---|
| Supply chain | OSV dumps for PyPI, crates.io, npm, Maven, Go | `Ecosystem`, `Package`, `PackageRelease`, `Advisory` |
| Vulnerabilities | NIST NVD JSON 2.0 (2002-2026 feeds), CISA KEV 2026.11.17, FIRST EPSS v2026.06.15 | `CVE`, `Product`, `Vendor` |
| Weaknesses and attack patterns | MITRE CWE 5.0, CAPEC 3.9 | `CWE`, `CWEGrouping`, `CWEView`, `CAPEC` |
| Adversary behaviour | MITRE ATT&CK 20.1 (Enterprise, Mobile, ICS) | `Tactic`, `Technique`, `ThreatGroup`, `Software`, `Campaign`, `Mitigation`, `DetectionStrategy`, `Analytic`, `DataComponent` |
| Defence, detection, controls | MITRE D3FEND 1.6.0, SigmaHQ rules, NIST SP 800-53 Rev 5 (OSCAL 5.2.0), NIST CSF 2.0 (OSCAL, with its SP 800-53 references) | `DefensiveTechnique`, `DigitalArtifact`, `DetectionRule`, `SecurityControl`, `CSFFunction`, `CSFCategory`, `CSFSubcategory` |
| Synthetic enterprise | `OpenSecOps-Twin`, generated from seed 20261116 | `Asset`, `SecurityZone`, `NetworkFlow`, `SBOMComponent`, `RemediationAction` |
| Direct mappings | CTID Mappings Explorer: KEV -> ATT&CK (KEV catalog of 2025-07-28) and NIST SP 800-53 Rev 5 -> ATT&CK, both written against ATT&CK 16.1; the graph's ATT&CK is 20.1, which still has every technique they name, some as revoked (each edge records `attack_version`) | edges `MAPS_TO_TECHNIQUE` (from `CVE`), `MITIGATES` (from `SecurityControl`) |
| Research papers | 417 papers from the samyama-research-kit cybersecurity run (OpenAlex metadata), linked to the CWE, CAPEC, ATT&CK technique or CVE they mention | `Paper`; edges `MENTIONS_CWE`, `MENTIONS_CAPEC`, `MENTIONS_TECHNIQUE`, `MENTIONS_CVE` |
| Standards layer | the vocabularies themselves, one node each, with version, licence and the labels they define; `LINKS_TO` between them with coverage counted from the build | `Vocabulary`, `Source` |

Every label, edge type, property and count is in [docs/schema.md](docs/schema.md).
Which ontologies, taxonomies, standards and coding systems the graph is built on, and the shape of
its seven taxonomy trees, are in [docs/ontology-taxonomies-and-standards.md](docs/ontology-taxonomies-and-standards.md);
the same vocabularies are catalogued in `Samyama.ai/samyama-ontologies` (domain `security`).
Licences, and what was left out and why, are in [PROVENANCE.md](PROVENANCE.md).

## Data: what's real, what's synthetic

Everything except the twin is real public registry data, with upstream ids
unchanged (`CVE-2021-44228`, `CWE-79`, `T1059.001`, `pkg:npm/lodash`). Every
node and edge records the registry it came from in `source`.

The `OpenSecOps-Twin` is synthetic: 500 assets in 5 security zones plus the
internet, 1,633 network flows (8 deliberately misconfigured), 2,421 installed
components that are real package versions from OSV (822 of them vulnerable),
and 830 remediation actions with a cost in hours (counts in
[docs/schema.md](docs/schema.md); the generator is [`etl/twin.py`](etl/twin.py)).
It gives the attack-path and remediation questions a company to run on
without using anyone's real network. The same seed always gives the same
twin.

No text written by a language model is in this graph. A separate research
graph built from the security literature links to it through the shared CVE,
CWE, CAPEC and ATT&CK ids.

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

python -m etl.download_data          # fetch every source into raw/ (624 MB), with SHA-256s
python -m etl.build                  # raw/ -> build/*.jsonl (about 3 min, 5.1 GiB peak memory)
python -m etl.snapshot               # build/ -> build/cybersec-kg.sgsnap, offline (about 2 min, 11.2 GiB peak)
python -m etl.loader --snapshot build/cybersec-kg.sgsnap --url http://127.0.0.1:8080
pytest                               # run tests
```

The headline counts are those of the release of 2026-11-26. The timings and
memory figures come from two earlier builds of the same sources:

- `etl.build`: 3 min 16 s and 5.1 GiB peak resident memory, measured with
  `/usr/bin/time -v` on 2026-12-01 on a shared laptop, rebuilding the
  build of 2026-11-25 from the same `raw/` (1,214,277 nodes, 2,951,965 edges);
- `etl.snapshot` (1 min 56 s, 11.2 GiB peak), the 40 s import and the
  engine's memory below: engine 1.15.0, an earlier build of 1,214,259 nodes
  and 2,945,450 edges ([docs/engine-notes.md](docs/engine-notes.md), items 2
  and 9).

Which commit each GitHub source is fetched at, and which sources are live
services that cannot be pinned, is in [PROVENANCE.md](PROVENANCE.md).

`etl.snapshot` needs the `samyama` binary (pass `--samyama PATH` or set
`SAMYAMA_BIN`). The full graph is above a server's default tenant quota of 1M
nodes and 1 GiB ([docs/engine-notes.md](docs/engine-notes.md), item 1), so start the engine with:

```bash
samyama --max-nodes unlimited --max-edges unlimited --max-memory-bytes unlimited
```

## Load it without building it

The release snapshot of 2026-11-26 (154 MB, schema and indexes included,
rebuilt 2026-12-01) imports into a fresh engine in about 60 s on a laptop
(engine 1.15.0). A plain `etl.snapshot` file of an earlier build (119 MB,
1,214,259 nodes) loads, indexes included, in 40 s; the engine's resident
memory (RSS) afterwards is about 2.8 GiB with the data alone and 4.3 GiB once
every index is built ([docs/engine-notes.md](docs/engine-notes.md), items 2
and 9):

```bash
python -m etl.loader --snapshot cybersec-kg.sgsnap --url http://127.0.0.1:8080
```

The snapshot is not committed to git; it is available on request.

## Check your own project (bring your own lockfile or SBOM)

With the graph loaded, one command matches a project's dependencies against
every OSV advisory, KEV and EPSS:

```bash
python -m etl.overlay path/to/package-lock.json --name my-app            # also: Cargo.lock, uv.lock,
python -m etl.overlay sbom.cdx.json --name my-service --dry-run          # CycloneDX or SPDX JSON
```

Each dependency's exact version is checked against the advisory's version
ranges. The report lists malicious packages first, then actively exploited
(KEV) bugs, then by EPSS, each with the dependency path that pulls it in.
The project is also written into the graph (an `Asset` of kind
`repository`, its `SBOMComponent`s and `DEPENDS_ON` / `VULNERABLE_TO`
edges), so it can be queried with everything else. Loading the same
`--name` again replaces it.

## Triage walkthrough

`python -m demo.triage` goes from a project's SBOM to a fix plan in five steps,
using only the MCP tools: what is malicious or actively exploited and how it is
pulled in, what attackers do with those CVEs (CTID), which defences, detections,
controls and CSF outcomes exist against that, the routes to the crown jewels in
the synthetic enterprise, and the most risk a budget can remove. See
[demo/README.md](demo/README.md).

Coverage of the CTID step: CTID mapped the KEV catalog of 2025-07-28, while the
graph has KEV 2026.11.17. Of its 1,782 CVEs, 424 have CTID techniques, all
among the 1,391 listed by 2025-07-28; none of the 391 added since has one, and
the walkthrough prints "no CTID mapping for this CVE" for them.

## Research papers

`data/research/` holds the 417 papers of the research-kit cybersecurity run
(4,826 papers in all) that mention a registry entry, and the 506 links (one
file per relationship), written by
`python -m etl.sources.research --run <research-kit run>`; the build reads
it from there. A paper keeps only its OpenAlex metadata (title, year, DOI,
venue, citations), cleaned field by field; 9 duplicates and 12 off-topic
papers are marked (`duplicate_of`, `off_topic`), not removed
([DATASET_CARD.md](DATASET_CARD.md), Known limitations). What a language
model extracted from the papers (methods, problems, results) stays in the
separate research snapshot, which joins this graph on the OpenAlex id
(`Paper.id`).

Each link carries `evidence`: `paper-text` when the match is in the paper's
own title or abstract, `llm-extract` when it was found only in a concept list
a language model extracted from the paper (155 of 506). On a hand-checked
seeded sample, 43 of 50 links were right. A link says the paper *mentions*
the entry, not that it attacks, defends or measures it.

From an exploited CVE, through the technique CTID maps it to, to the papers
that name that technique in their own title or abstract:

```cypher
MATCH (c:CVE)-[m:MAPS_TO_TECHNIQUE]->(t:Technique)<-[r:MENTIONS_TECHNIQUE]-(p:Paper)
WHERE c.in_kev = true AND m.source = 'ctid-mappings' AND r.evidence = 'paper-text'
RETURN c.id AS cve, t.name AS technique, p.title AS paper, p.year AS year
ORDER BY cve, paper
```

| cve | technique | paper | year |
|---|---|---|---:|
| CVE-2021-32030 | Network Sniffing | Network Intrusion Detection for IoT Security Based on Learning Techniques | 2019 |
| CVE-2022-1040 | Network Sniffing | Network Intrusion Detection for IoT Security Based on Learning Techniques | 2019 |
| CVE-2025-0282 | Active Scanning | Honey Configs: Measuring The Emerging Exploitation of Cloud IP Address Reuse | 2026 |
| CVE-2025-0282 | Active Scanning | Scanning the Internet for Liveness | 2018 |

Most of the reach is through the weakness instead: on the 2026-11-26 release,
732 of 1,782 KEV CVEs reach a paper (paper text only; 760 with the model's
extracts too), almost all because a paper names their CWE, such as
out-of-bounds write. Leaving out the 9 duplicate and 12 off-topic papers
changes neither figure. No paper in the run names a KEV CVE itself
([docs/bridge-audit.md](docs/bridge-audit.md)). The `research_papers` tool
walks every route (the paper names the CVE, its weakness, its CTID technique,
or an attack pattern on its weakness), most direct first.

## Export as RDF

```bash
python -m etl.rdf --build build                     # build/cybersec-kg.ttl.gz: the whole graph, streamed
python -m etl.rdf --build build --only-knowledge    # registry layers without the NVD and OSV inventories
```

On the build of 2026-11-26 before the research layer (1,214,504 nodes,
2,953,059 edges), the whole graph is 14.2M triples, 93 MB gzipped, written in
about 2 minutes in 14 MiB of memory (peak RSS, flat: one line at a time); measured again
on 2026-12-01 with the same counts. Node embeddings, nested values and edge
properties are not carried; the report written beside the Turtle
(`cybersec-kg.report.json`) counts them. Labels, properties or edge types that
are not valid Turtle local names are written as full IRIs. The output parses as
Turtle with the expected triple count (`tests/test_rdf.py`), and a SPARQL count
over it and the same count in Cypher on the engine agree (three checks).

## The query catalog and the MCP tools

[`benchmarks/catalog/cybersec.queries.json`](benchmarks/catalog/cybersec.queries.json)
holds 100 questions in six classes, 15 of them deliberately unanswerable,
each with its Cypher, a difficulty, and the row count and answer hash it
gives on the released snapshot. The questions are written in
[`benchmarks/catalog/questions.py`](benchmarks/catalog/questions.py); how the
catalog is blessed and checked is in [benchmarks/README.md](benchmarks/README.md).

[`mcp_server/`](mcp_server/) exposes 13 tools over a running engine:
`cve_lookup`, `package_advisories`, `sbom_blast_radius`, `kev_epss_triage`,
`cwe_subtree_exposure`, `technique_coverage`, `d3fend_sigma_coverage_gap`,
`nist_control_impact`, `attack_paths_to_crown_jewels`,
`min_cut_to_crown_jewel`, `pareto_remediation_plan`, `semantic_search` and
`research_papers` (the papers about an entry).

The same 100 questions were asked in plain English through the engine's NLQ
endpoint, with a local 7B model (run of 2026-11-26,
[benchmarks/nlq/README.md](benchmarks/nlq/README.md)). Of the 85 answerable
questions, 2 came back with the catalog's answer: 71 gave other rows, 9 were
rejected by the engine (the generated query did not parse), and 3 timed out.
Of the 15 unanswerable ones, none was refused (the engine cannot refuse) and
none invented an answer: 13 returned nothing and 2 were rejected. For now the tools and the catalog are the reliable way
in.

## The MCP server

The thirteen tools and the server's security contract (read-only queries, argument
checks, the SBOM sandbox) are in [mcp_server/README.md](mcp_server/README.md).

```bash
pip install -e ".[mcp]"
cybersec-kg-mcp                # or python -m mcp_server.server; CYBERSEC_KG_URL picks the engine
```

The thirteen tools are in [`mcp_server/tools.py`](mcp_server/tools.py) and
[`mcp_server/research_tool.py`](mcp_server/research_tool.py); how each
argument is checked is in [`mcp_server/args.py`](mcp_server/args.py).

`sbom_blast_radius` reads a lockfile or SBOM on the machine the server runs
on, so it is sandboxed by default: only lockfile and SBOM names, at most
20 MB, and only under the directory the server was started in. An MCP client
usually starts the server itself, often in your home directory, and then
every project under it would be readable; so when the server's directory is
your home directory or `/`, the tool refuses until `CYBERSEC_KG_SBOM_ROOT`
names the tree to allow. Setting it is the recommended way to run the tool
from an MCP client. A path outside that tree gets the same answer as a
missing file.

## Demo

The GIF at the top is `python -m demo.demo`: ten questions that follow one
bug, Log4Shell, from the public record into the synthetic enterprise and on to
the fix, every number read from the graph at run time. The questions, how to
run it and how the GIF was recorded are in [demo/README.md](demo/README.md).

A 45-minute narrated walkthrough was recorded on the Samyama cloud console
(graph.samyama.cloud) against Samyama Enterprise 1.14.0, on the release of
2026-11-26. It follows Log4Shell from the public record (the CVE, the
products it affects, its weakness and the techniques that use it) to the
five systems of the synthetic enterprise that run it, one of them a
crown-jewel database three network hops from the internet; then the route
from the internet to that crown jewel, and the fix: the fewest hours of work
after which no crown jewel can be compromised from the internet (16, by an
exact cut), against 94 when upgrades are taken in CVSS order.

- The video, its run steps and queries, and a demo guide (PDF) are
  available on request.

The `demo.triage` walkthrough in [demo/README.md](demo/README.md) runs the
same kind of story from a terminal, through the MCP tools.

## Engine notes

What building this KG found out about the engine (quotas, the hierarchy
index, procedures that cannot take values from a `MATCH`) is recorded with
the measurements in [docs/engine-notes.md](docs/engine-notes.md).

## Structure

```
etl/          # download_data, build (one reader per source in etl/sources/), loader,
              # snapshot, audit, overlay (bring your own lockfile), delta, twin
schema/       # cybersec_kg.cypher: constraints and indexes
mcp_server/   # MCP server: 13 tools over the KG
benchmarks/   # the verified query catalog
data/         # research/: papers and their registry links, exported from samyama-research-kit
demo/         # the narrated terminal demo (and its GIF), the triage walkthrough
docs/         # schema, ontologies and standards, bridge-coverage audit, engine notes
tests/        # pytest
pyproject.toml
```

## License

Code: Apache-2.0 ([LICENSE](LICENSE)). Data keeps the terms of each source;
all are cleared for redistribution in [PROVENANCE.md](PROVENANCE.md).

© The MITRE Corporation. ATT&CK®, CWE™, CAPEC™ and D3FEND™ content is
reproduced and distributed with the permission of The MITRE Corporation.
