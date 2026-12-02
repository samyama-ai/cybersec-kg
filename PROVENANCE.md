# Data Provenance & License Clearance (`cybersec-kg`)

Every source entering `cybersec-kg` is cleared for public redistribution prior to ingestion (`redistributable` verdict required on export). Pipeline execution separates `fetch` (recording raw upstream SHA-256 digests and retrieval timestamps) from `etl` and `.sgsnap` export.

## Source Registry

| Source ID | Dataset | Canonical URI | License / Terms | Verdict | Required Attribution |
|---|---|---|---|---|---|
| `osv` | Open Source Vulnerabilities (OSV.dev) | `https://osv-vulnerabilities.storage.googleapis.com/` | `CC-BY-4.0` | `redistributable` | OSV.dev / Google Open Source Security Team (`CC-BY-4.0`) |
| `nvd` | NIST National Vulnerability Database (JSON 2.0) | `https://nvd.nist.gov/vuln/data-feeds` | US Public Domain (`17 U.S.C. § 105`) | `redistributable` | Data provided by NIST NVD (not endorsed by NIST) |
| `cisa-kev` | CISA Known Exploited Vulnerabilities Catalog | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | US Public Domain / `CC0-1.0` | `redistributable` | Cybersecurity and Infrastructure Security Agency (CISA) |
| `first-epss` | FIRST Exploit Prediction Scoring System | `https://epss.cyentia.com/` | Open Data (FIRST.org attribution) | `redistributable` | FIRST.org, Inc. EPSS (`https://www.first.org/epss`) |
| `mitre-cwe` | MITRE Common Weakness Enumeration | `https://cwe.mitre.org/data/downloads.html` | MITRE Royalty-Free License | `redistributable` | "© The MITRE Corporation. Reproduced and distributed with permission." |
| `mitre-capec` | MITRE Common Attack Pattern Enumeration and Classification | `https://capec.mitre.org/data/downloads.html` | MITRE Royalty-Free License | `redistributable` | "© The MITRE Corporation. Reproduced and distributed with permission." |
| `mitre-attack` | MITRE ATT&CK STIX 2.1 (`mitre/cti` / `attack-stix-data`) | `https://github.com/mitre-attack/attack-stix-data` | MITRE Royalty-Free License | `redistributable` | "© The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation." |
| `mitre-d3fend` | MITRE D3FEND Ontology & Mappings | `https://d3fend.mitre.org/ontologies/` | MITRE Royalty-Free License / `CC-BY-4.0` | `redistributable` | MITRE D3FEND™ (`https://d3fend.mitre.org`) |
| `sigmahq` | SigmaHQ Open Detection Rules (core rules) | `https://github.com/SigmaHQ/sigma` | Detection Rule License (DRL 1.1) / `Apache-2.0` | `redistributable` | SigmaHQ Contributors (preserve rule `author` & `license` fields) |
| `nist-oscal` | NIST SP 800-53 Rev 5 controls and baselines, and the NIST CSF 2.0 core: functions, categories, subcategories, their text, status and withdrawals (OSCAL JSON) | `https://github.com/usnistgov/oscal-content` | US Public Domain (`CC0-1.0`) | `redistributable` | National Institute of Standards and Technology (NIST) |
| `opensecops-twin` | Synthetic Enterprise Cloud/K8s/OT Topology | Generated deterministically in `etl/twin.py` | `Apache-2.0` | `redistributable` | Samyama AI |
| `ctid-mappings` | CTID Mappings Explorer: KEV -> ATT&CK and NIST SP 800-53 Rev 5 -> ATT&CK | `https://github.com/center-for-threat-informed-defense/mappings-explorer` | `Apache-2.0` | `redistributable` | MITRE Center for Threat-Informed Defense (Mappings Explorer) |
| `nist-cprt` | NIST CSF 2.0 Reference Tool export: the CSF 2.0 core with its informative references. Only the lines that cite an SP 800-53 Rev 5 release on subcategory rows are read (`SP 800-53 Rev 5.1.1: AC-02`, `SP 800-53 Rev 5.2.0: AC-02`; the file of 2026-11-26 cites those two releases, and each edge's `revisions` records which); nothing else in the export enters the graph. NIST labels it user-generated from the tool, not an official publication | `https://csrc.nist.gov/extensions/nudp/services/json/csf/download?olirids=all` (a service of the tool, not a versioned release; the manifest's SHA-256 pins the file a build read, retrieved 2026-11-26 for the current build) | US Public Domain (`17 U.S.C. § 105`), for the NIST content read; see below | `redistributable` | National Institute of Standards and Technology (NIST) |
| `openalex` | OpenAlex works: title, year, DOI, type, venue, citation count and open-access URL of the papers that mention a registry entry (read from the samyama-research-kit run, `data/research/papers.jsonl`, cleaned field by field as `etl/sources/research_clean.py` describes, with each per-record correction and its evidence in `data/research/corrections.jsonl`; counts in `data/research/meta.json`) | `https://openalex.org` (API: `https://api.openalex.org/works`) | `CC0-1.0` | `redistributable` | OpenAlex (OurResearch) |
| `research-kit-linker` | Which paper mentions which CWE, CAPEC, ATT&CK technique or CVE, by id or official name (`data/research/links-*.jsonl`, one file per relationship; run, linker commit and measured precision in `data/research/meta.json`) | Samyama's research kit (linker commit in `meta.json`); the output it produced is in this repository | `Apache-2.0` | `redistributable` | Samyama AI |

**NIST CSF 2.0 comes from two sources, with no overlap.** `nist-oscal` supplies every CSF node
(`CSFFunction`, `CSFCategory`, `CSFSubcategory`, with `name`, `text`, `status` and `WITHDRAWN_TO`); the
Reference Tool export's own copy of the core is not read. `nist-cprt` supplies only the
`CSFSubcategory-[:REFERENCES_CONTROL]->SecurityControl` edges (`source: "nist-cprt"`). A reference
to a subcategory id the OSCAL catalog does not have is dropped as a dangling edge and counted in
`build/summary.json`. Without the OSCAL catalog no CSF is loaded; without the export the tree is
loaded with no references. Both cases print a warning, and the graph then has no `nist-cprt`
`Source` node; without the OSCAL catalog there is no `nist-csf-2` `Vocabulary` node either. That
node's `version` is the CSF catalog's own (1.2.1), not the SP 800-53 catalog's, although both
are read from `nist-oscal`.

**Family-level references are not linked.** A reference names a control (`AC-02`) or an enhancement
(`SA-08(03)`); one that names only a control family, with no number, is not linked to anything,
because `REFERENCES_CONTROL` points at a `SecurityControl`, not at a `ControlFamily`. The
export of 2026-11-26 has six such lines, all on subcategory rows: `GV.OC-03` cites `PT`, and
`PR.IR-03` cites `CP` and `IR`, each once for Rev 5.1.1 and once for Rev 5.2.0. They are left
out without a count or a warning.

**What the `nist-cprt` licence covers.** The export also lists references to frameworks NIST does not
publish (among them ISO/IEC 27001, PCI DSS, CSA CCM v4.0 and CIS Controls). Their terms are not
assessed here, because those lines are not read and nothing from them enters the graph. The licence
in the table is that of what is read: the CSF 2.0 subcategory ids and the SP 800-53 references, both
works of NIST. It is written as for `nvd`, citing the statute; the `nist-oscal` row, also NIST's
work, gives `CC0-1.0` beside it. The graph's `Source` node carries the short form `US Public Domain`
for `nist-cprt`, `nvd` and `nist-oscal` alike.

The versions read by a build, with each file's URL, retrieval time and SHA-256, are recorded in `raw/manifest.json` and in the graph's `Source` nodes; the versions of the current build are listed in [DATASET_CARD.md](DATASET_CARD.md).

The four GitHub sources (`mitre-attack`, `sigmahq`, `nist-oscal`, `ctid-mappings`) are fetched at a fixed commit, named in `etl/download_data.py`: the branch head on the day the current build's files were fetched, checked by fetching each file again from that commit and comparing its SHA-256 with the manifest (the Sigma archive matches file by file; its zip differs only in the name of its top folder). The other sources (`osv`, `nvd`, `cisa-kev`, `first-epss`, `mitre-cwe`, `mitre-capec`, `mitre-d3fend`) are not on GitHub and are read from live or "latest" URLs, which have no commit to pin; for them the manifest's SHA-256 is the record of what a build read, and a later fetch may get newer data.

## Explicitly Excluded Sources (`local-only` / Non-Redistributable)

- **ISO/IEC 27001 / 27002 control text:** Copyrighted by ISO; never ingested.
- **CIS Benchmarks prose/PDFs:** Proprietary CIS terms; never ingested.
- **Commercial threat-intelligence feeds & customer telemetry:** Strictly prohibited in this repository.
