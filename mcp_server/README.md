# MCP server

Thirteen tools over cybersec-kg, shaped around the questions a security team
asks. How to install and start the server is in the main README,
[The MCP server](../README.md#the-mcp-server); each tool is documented in
[`tools.py`](tools.py) and [`research_tool.py`](research_tool.py), and the argument checks are in [`args.py`](args.py).

| Tool | Answers |
|---|---|
| `cve_lookup` | one CVE: scores, KEV, weaknesses, advisories, products, CTID techniques |
| `package_advisories` | the advisories on an open-source package, or on one version of it |
| `sbom_blast_radius` | a lockfile or SBOM on this machine matched against the graph |
| `kev_epss_triage` | the CVEs worth fixing first: by KEV, then EPSS, then CVSS |
| `cwe_subtree_exposure` | a weakness and everything under it: CVEs and exploited CVEs |
| `technique_coverage` | one ATT&CK technique: who uses it, what defends, detects and mitigates it |
| `d3fend_sigma_coverage_gap` | live techniques with neither a D3FEND defence nor a Sigma rule |
| `nist_control_impact` | what one SP 800-53 control reaches |
| `attack_paths_to_crown_jewels` | shortest routes from the internet to crown jewels in the synthetic enterprise |
| `min_cut_to_crown_jewel` | the fewest flows that, closed, cut every route to one asset (exact) |
| `pareto_remediation_plan` | the most risk a budget of hours removes (exact 0/1 knapsack, with greedy baselines) |
| `semantic_search` | registry entries closest in meaning to a text (vector search) |
| `research_papers` | the papers that mention a CVE, its weakness, its CTID technique or an attack pattern, most direct first; each with `duplicate_of` and `off_topic` as the cleaned metadata marks them |

## Security contract

What the server guarantees a client, and the tests that hold it to that.

**Read-only.** Every query is fixed text in `tools.py` or `research_tool.py`;
no tool takes Cypher, and none of the texts has a write clause (`CREATE`,
`MERGE`, `SET`, `DELETE`, `REMOVE`, `DROP`). `semantic_search` picks one of five fixed queries by label.
The two remediation tools compute their answers in Python, outside the
engine, rather than call `algo.or.solve`, which writes to the graph
([engine notes](../docs/engine-notes.md), item 7). The engine's query endpoint
itself accepts writes: read-only is a property of this server's queries, not
of the engine, so point the server at an engine you would also let a reader
use. Checked by `tests/test_mcp_contract.py` and, for `research_tool.py`,
`tests/test_research_tool_review.py`.

**Argument checks.** Every argument is checked before anything reaches the
engine ([`args.py`](args.py)) and is sent as a bound parameter (`$name`),
never pasted into the query text:
- ids against strict patterns (CVE, CWE, ATT&CK technique, SP 800-53
  control, asset, package URL, version);
- a flag takes true or false (or the strings "true"/"false"), a number takes
  a number or its digits, and anything else is refused rather than coerced;
- `limit` is clamped to 1-100 and `k` to 1-25; `budget_hours` outside
  1-20000 is refused.

A refused argument is an MCP error result with a plain message, as is an
engine that answers with an error and an engine or embedding service that
cannot be reached. An id that is not in the graph answers `found: false` with
a sentence, not an empty list. Checked by `tests/test_mcp_tools.py`.

**The SBOM sandbox.** `sbom_blast_radius` is the one tool that reads a file,
on the machine the server runs on, so it reads:
- only lockfile and SBOM names (`package-lock.json`, `npm-shrinkwrap.json`,
  `Cargo.lock`, `uv.lock`, `bom.json`, `sbom.json`, `*.cdx.json`,
  `*.spdx.json`), at most 20 MB;
- only under one directory tree: `CYBERSEC_KG_SBOM_ROOT` when it is set,
  otherwise the directory the server was started in;
- after resolving the path: `~` is expanded and symlinks are followed before
  the check, so a symlink inside the tree that points out of it is refused,
  and one that points to another file inside the tree is allowed.

A path outside the tree gets the same answer as a missing file, so a client
cannot learn which files exist elsewhere. The tool writes nothing. Checked by
`tests/test_mcp_tools.py` and `tests/test_mcp_contract.py`.
