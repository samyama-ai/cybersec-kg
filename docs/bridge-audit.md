# Bridge-coverage audit

How much of the chain CVE → CWE → CAPEC → ATT&CK actually holds in the public
registries. Reproduce with `python -m etl.download_data && python -m etl.build &&
python -m etl.audit` (add `--check URL` after `python -m etl.loader` to re-ask
the key numbers in Cypher).

## Run of 2026-11-18

Releases read: CWE 5.0 (2026-10-28), CAPEC 3.9 (2023-01-24), ATT&CK 20.1
(Enterprise, Mobile, ICS), CISA KEV 2026.11.17 (1,782 entries), EPSS model
v2026.06.15 scores of 2026-11-17, NVD JSON 2.0 yearly feeds 2002–2026
(427,567 CVEs; every one of the 407,165 EPSS-scored CVEs is in NVD).
Without NVD the graph is 10,042 nodes and 43,451 edges and loads on Samyama
Graph 1.14.0 with counts equal to the build; with NVD the build has 427,567
CVEs and 1.54 M CVE→product edges (build 154 s, 5.6 GB peak memory).

| Link | Measured |
|---|---|
| Live CWE weaknesses with a live CAPEC | 335 / 956 (35.0%) |
| CWE→CAPEC edges asserted by both CWE and CAPEC | 1,210 / 1,210 |
| Live CAPEC patterns with a live ATT&CK technique | 175 / 558 (31.4%) |
| CAPEC→ATT&CK edges pointing at a revoked or deprecated technique | 49 / 306 (16.0%) |
| CAPEC→ATT&CK edges asserted by both CAPEC and ATT&CK | 0 / 306 (CAPEC alone 271, ATT&CK alone 35) |
| Live ATT&CK techniques reachable from any CWE | 168 / 935 (18.0%) |
| KEV CVEs with a CWE (KEV's own list / with NVD's assignments) | 1,607 (90.2%) / 1,782 (100%) |
| ...of which only a grouping or NVD placeholder, no weakness (with NVD) | 139 / 1,782 (7.8%) |
| KEV CVEs reaching an ATT&CK technique, using only the CVE's own CWE (KEV / with NVD) | 535 (30.0%) / 613 (34.4%) |
| KEV CVEs reaching an ATT&CK technique, also through the CWE's ancestors (KEV / with NVD) | 1,499 (84.1%) / 1,592 (89.3%), median 8 techniques each |

### Defence end of the chain (D3FEND 1.6.0, NIST SP 800-53 Rev 5 OSCAL 5.2.0)

| Link | Measured |
|---|---|
| Live ATT&CK Enterprise techniques countered by a D3FEND technique | 311 / 706 (44.1%), median 10 defences each |
| ...with a NIST 800-53 control behind that defence | 220 / 706 (31.2%) |
| KEV CVEs with the full chain CVE → CWE → CAPEC → technique → D3FEND → NIST control, own CWE only | 485 / 1,782 (27.2%) |
| ...also through the CWE's ancestors | 1,589 / 1,782 (89.2%) |

COUNTERS is inferred as D3FEND relates the two sides: the attack's artifact is
the artifact the defence acts on, or a subclass of it. Only relations each
technique states itself are used (207 of 466 defensive techniques state one),
so the defence figures are a floor. 27 D3FEND ids (all `D3A-…`) are carried
by two classes each; the first is kept.

### Detection (SigmaHQ) and supply chain (OSV)

| Link | Measured |
|---|---|
| Live Enterprise techniques with a Sigma rule | 401 / 706 (56.8%) |
| Sigma rule→technique links pointing at a current technique | 4,513 / 4,513 |
| KEV CVEs with a Sigma rule for that exact CVE | 100 / 1,782 (5.6%) |
| OSV advisories (PyPI, crates.io, npm, Maven, Go dumps) | 279,755, of which 236,607 malicious-package reports |
| OSV vulnerability advisories with a CVE id | 38,528 / 43,148 (89.3%) |
| KEV CVEs that affect an open-source package in OSV | 95 / 1,782 (5.3%) |

Packages with the most KEV CVEs: Apache Struts2 core (6), Langflow (5),
Tomcat embed core (5), Jenkins core (4), Salt (3). Full build with every
source: 1,208,837 nodes and 2,918,514 edges in 148 s, 5.7 GB peak memory.

### Direct mappings against the weakness route (CTID Mappings Explorer, build of 2026-11-25)

The Center for Threat-Informed Defense publishes hand-made KEV → ATT&CK
mappings (KEV catalog of 2025-07-28, ATT&CK 16.1; Apache-2.0). The graph reads
ATT&CK 20.1, which still has every technique id CTID maps to (no CTID edge is
dropped as dangling); some of them are revoked in 20.1.

Every KEV denominator below is the catalog this build read (2026.11.17, 1,782
CVEs). CTID mapped the catalog of 2025-07-28, so a CVE added to KEV after that
date cannot have a CTID mapping: the CTID shares are of the current catalog,
not of the entries CTID saw. Techniques are compared at the parent technique,
since CTID often names a sub-technique.

| Link | Measured |
|---|---|
| KEV CVEs with a CTID mapping | 424 / 1,782 (23.8%), median 2 techniques each |
| ...that the CWE → CAPEC route also reaches (own CWE / with ancestors), of the 424 | 141 (33.3%) / 398 (93.9%) |
| ...where the two routes name a common parent technique (own CWE / with ancestors), of the 424 | **15 (3.5%) / 32 (7.5%)** |
| KEV CVEs that reach a technique through CTID but not through their own CWE | 283 / 1,782 (15.9%) |
| KEV CVEs reaching a technique by either route (own CWE or CTID) | 896 / 1,782 (50.3%), up from 613 (34.4%) |
| CTID mapping types | exploitation technique 477, primary impact 422, secondary impact 329 |
| Techniques CTID maps most KEV CVEs to | T1059 (170), T1190 (157), T1068 (69), T1005 (46), T1078 (46) |
| KEV CVEs with a CTID technique that a NIST SP 800-53 control mitigates (CTID; build of 2026-11-26) | 419 / 1,782 (23.5%) |
| ...of those, the CVEs where such a control is also referenced by an active NIST CSF 2.0 subcategory (build of 2026-11-26) | all 419 (23.5% of 1,782) |

In these two rows, as in the rest of the table, the denominator is every KEV CVE
in the build (catalog 2026.11.17), while CTID's KEV mappings stop at the catalog
of 2025-07-28, so CVEs added to KEV after that date cannot have a CTID route.
The CSF row equals the SP 800-53 row because, for each of the 419, at least one
of its mitigating controls has a CSF 2.0 reference; it is measured, not copied
(`etl/audit.py`, withdrawn subcategories excluded).

Three examples. Log4Shell (CVE-2021-44228): CTID gives Exploit Public-Facing
Application, Data Encrypted for Impact, Resource Hijacking, Web Shell and
Stage Capabilities; the weakness route, through four CWEs and 55 CAPEC
patterns, gives Obfuscated Files, Code Signing, Hijack Execution Flow and
others, none of which describe the exploit. MOVEit Transfer (CVE-2023-34362,
CWE-89) and Pulse Connect Secure (CVE-2019-11510, CWE-22): CTID gives seven and
four techniques; the weakness route through the CVE's own CWE gives none,
because the CAPEC patterns of those CWEs map to no technique.

NIST SP 800-53 → ATT&CK (CTID, Rev 5, ATT&CK 16.1): 5,264 distinct
control-technique links from 109 controls, reaching 470 of the graph's 1,158
`Technique` nodes (ATT&CK 20.1, all three domains, sub-techniques and revoked
techniques included); CTID marks 96 more mappings non-mappable, and those are
not loaded.

### Research papers (samyama-research-kit run `cybersec`, build of 2026-11-26)

417 of the run's 4,826 papers mention a registry entry by id or official name
(506 links; 43 of 50 right on a seeded hand-checked sample). `paper-text`
links are found in the paper's title or abstract; `llm-extract` ones only in
a language model's extract of the paper.

| Link | All links | Paper text only |
|---|---:|---:|
| Paper -> CWE | 307 | 215 |
| Paper -> CAPEC | 139 | 85 |
| Paper -> ATT&CK technique | 57 | 48 |
| Paper -> CVE | 3 | 3 |
| KEV CVEs with a paper that names the CVE | 0 / 1,782 | 0 |
| ...with a paper on the CVE's own weakness | 640 | 628 |
| ...with a paper on an attack pattern of that weakness | 309 | 299 |
| ...with a paper on its CTID technique | 15 | 3 |
| **KEV CVEs that reach at least one paper** | **760 (42.6%)** | **732 (41.1%)** |
| ATT&CK techniques a paper mentions | 16 | 11 |

Without the 9 papers marked as duplicates and the 12 marked off topic
(`duplicate_of`, `off_topic`; 396 papers linked), every figure in the last
five rows is the same: 760 (42.6%) and 732 (41.1%) KEV CVEs, 16 and 11
techniques (measured on the 2026-11-26 release, 2026-12-01).

The reach is topical, not specific: the largest shares come through four
weaknesses (KEV CVEs with that weakness, papers on it; a CVE with two of
them counts under both): CWE-787 out-of-bounds write: 169, 34; CWE-20 input
validation: 132, 1; CWE-416 use after free: 109, 14; CWE-119 memory buffer:
100, 41. The research run sampled 64 researchers' work, which is about how
classes of bug are found and stopped, not about single CVEs.

## What the numbers say

- The CWE↔CAPEC link is the solid one: both catalogs publish every edge.
- The CAPEC↔ATT&CK link is the weak one. CAPEC has not been released since
  January 2023, one edge in six points at a technique ATT&CK has since
  revoked or deprecated, and the two catalogs never assert the same edge.
- Sigma is current where CAPEC is stale: every rule points at a live
  technique. But almost no exploited bug has a rule of its own.
- Most actively exploited bugs are in vendor products, not open-source
  packages: only 95 KEV CVEs touch a package in OSV.
- Walking up the CWE hierarchy raises KEV reach from 34% to 89% (with NVD's
  CWE assignments; 30% to 84% from KEV's own CWE list), but each CVE then
  reaches a median of 8 techniques. That is coverage, not accuracy, and it is
  now measured against an independent mapping: of the 424 KEV CVEs CTID's
  analysts mapped, the weakness route shares a parent technique with them for
  only 15 (3.5%) through the CVE's own CWE, and 32 (7.5%) with ancestors.
  Most of the gap is the route not reaching a technique at all (it reaches 141
  of the 424 through the own CWE); where it does reach one, it agrees for 15
  of 141 (own CWE) and 32 of 398 (with ancestors). The weakness route should
  not be presented as "the techniques this CVE enables".
- Research papers reach 42.6% of KEV CVEs, almost all through the weakness
  class; none names a KEV CVE. A paper link answers "what research is there
  on this kind of bug", not "who studied this CVE".

## Schema facts found on the way

- CWE 5.0 renamed categories to groupings (`<Grouping>`, same ids). KEV
  still cites 63 grouping ids as if they were weaknesses (e.g. CWE-264,
  now the obsolete grouping "Permissions, Privileges, and Access Controls");
  the graph keeps those links and marks them `target_is_grouping`.
- ATT&CK 20.1 has deprecated every data source; detection is modelled as
  detection strategy → analytic → data component.
