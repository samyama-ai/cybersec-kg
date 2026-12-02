# Demo

![Cybersecurity KG demo](cybersec-kg.gif)

Ten questions that follow one bug, Log4Shell (CVE-2021-44228), from the public
record into one enterprise. First what the registries say about it: its scores
and weaknesses, the products it affects, what attackers do with it, and what
counters and detects that. Then where it runs in the synthetic enterprise, the
route from the internet to the crown jewel that runs it, and what fixing it
costs.

| # | Layer | Question |
|---:|---|---|
| 1 | real | Thirteen public registries, each with its licence |
| 2 | real | Log4Shell in the public record: CVSS, EPSS, in KEV since, weaknesses |
| 3 | real | The vendors whose products it affects |
| 4 | real | What an attacker does with it (CTID's ATT&CK mapping) |
| 5 | real | What counters the way in (D3FEND, and the NIST controls behind each) |
| 6 | real | What detects it (Sigma rules) |
| 7 | real bug, synthetic estate | Where it runs in the enterprise |
| 8 | synthetic | The route from the internet to the crown jewel |
| 9 | synthetic | What removes it, and what each fix costs |
| 10 | real bug, synthetic estate | The cheapest upgrades that take exploited bugs off the crown jewels |

The ten queries in full are in [`queries.cypher`](queries.cypher).

## Run it

With the graph loaded on an engine (README, "Load it without building it"):

```bash
pip install -e ".[demo]"                                  # rich, for the terminal output
python -m demo.demo --url http://127.0.0.1:8080           # paced, one step after another
python -m demo.demo --url http://127.0.0.1:8080 --long    # long form: one tall report, as in the GIF
python -m demo.demo --url http://127.0.0.1:8080 --slides  # one query per screen
python -m demo.demo --url http://127.0.0.1:8080 --no-pause
```

Every number is read from the graph at run time, including the counts on the
title card. Each step carries a tag: `real data` (the public registries),
`synthetic enterprise`, or `real bug on the synthetic enterprise`.

## The recording

Long form: the whole report on one tall screen, in the layout of the other
Samyama KG demos.

| File | |
|---|---|
| `cybersec-kg.gif` | 1322 by 4234 pixels, 708 KB |
| `cybersec-kg.cast` | The asciinema recording the GIF was rendered from |
| `record.sh` | Records and renders both, and rewrites `queries.cypher` |

Recorded on 2026-12-02 against the release of 2026-11-26 (1,214,925 nodes,
2,953,571 edges) on a Samyama 1.15.0 engine. The closing lines say that the
enterprise is synthetic; keep them in any copy that is shared.

### Record it again

```bash
demo/record.sh                                   # http://127.0.0.1:8080, graph default
demo/record.sh http://127.0.0.1:8080 cybersec
GIF_HOLD=20 demo/record.sh                       # a longer hold at the end
```

## `demo.triage`: from a project's SBOM to a fix plan

```bash
CYBERSEC_KG_URL=http://127.0.0.1:8080 python -m demo.triage                          # the example SBOM
CYBERSEC_KG_URL=http://127.0.0.1:8080 python -m demo.triage path/to/uv.lock --budget 80
CYBERSEC_KG_URL=http://127.0.0.1:8080 python -m demo.triage --json triage.json       # every tool result, as data
```

Five steps, each made only of calls to the MCP tools (`mcp_server/tools.py`), so
every number on screen comes from the graph:

1. What in the project is malicious or actively exploited, and the dependency
   path that pulls it in (`sbom_blast_radius`).
2. For each actively exploited CVE: CVSS, EPSS, ransomware use, and the ATT&CK
   techniques CTID's analysts map it to, with their role (`cve_lookup`). CTID
   mapped the KEV catalog of 2025-07-28: 424 of the 1,782 CVEs in KEV
   2026.11.17 have techniques, and none of the 391 added since 2025-07-28
   does, so for those this step says "no CTID mapping for this CVE".
3. For those techniques: the D3FEND defences, Sigma rules, NIST SP 800-53
   controls and CSF 2.0 outcomes against them, and the gaps
   (`technique_coverage`).
4. In the synthetic enterprise: how many crown jewels the internet reaches,
   the nearest one's route, and the fewest flows that cut every route
   (`attack_paths_to_crown_jewels`, `min_cut_to_crown_jewel`).
5. The most risk a budget of engineering hours removes, exactly, against
   ranking by CVSS (`pareto_remediation_plan`).

[`example-sbom.cdx.json`](example-sbom.cdx.json) is a made-up project
("payments-api"): seven real package versions, among them log4j-core 2.14.1
(pulled in by struts2-core), Spring Boot 2.5.10, Pillow 9.0.0 and `lodash-lib`
1.0.0, an npm package OSV reports as malicious. Steps 4 and 5 run on the
synthetic OpenSecOps-Twin, not on any real network.

On the full graph (engine 1.15.0, laptop) the walkthrough takes about 20 s and
finds: the malicious package; eight actively exploited CVEs in four
components, Log4Shell among them via struts2-core; techniques such as
Exploitation for Client Execution (from the libwebp bug in Pillow) with no
D3FEND defence, Sigma rule or NIST control mapped; 14 of 15 crown jewels
reachable; and, at 40 hours, an exact plan removing 115.9 risk against 30.8
for ranking by CVSS.

## The 45-minute video

A 45-minute narrated walkthrough was recorded on the Samyama cloud console
(graph.samyama.cloud) against Samyama Enterprise 1.14.0, on the release of
2026-11-26 (1,214,925 nodes, 2,953,571 edges). The story:

1. Log4Shell in the public record: the CVE, the products it affects, its
   weakness, and the ATT&CK techniques that use it.
2. Where it runs: five systems of the synthetic enterprise, one of them a
   crown-jewel database three network hops from the internet.
3. The route from the internet to that crown jewel.
4. The fix: the fewest hours of work after which no crown jewel can be
   compromised from the internet, 16 by an exact cut, against 94 when
   upgrades are taken in CVSS order.

The video also shows vector search, natural-language questions, graph
algorithms and optimization on the same graph.

- The video, its run steps and queries (engine, tenant and model set-up),
  and a demo guide (PDF) are available on request.

The enterprise is synthetic and describes no real organisation.
