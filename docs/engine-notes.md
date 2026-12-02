# Engine notes

What building and loading this KG showed about Samyama Graph. Each item says
which engine version it was seen on and how it was measured, so it can be
re-checked when the engine changes (KG-12).

## 1. The full graph is above a default tenant's quota

**Seen on:** 1.14.0, 1.15.0.

A tenant's default limits are 1,000,000 nodes and 1 GiB of memory. The full
graph had 1,214,259 nodes in the build of 2026-11-25 before the standards
layer (later builds add a few hundred more), so a default server refuses it
part-way. Start
the engine with `--max-nodes unlimited --max-edges unlimited
--max-memory-bytes unlimited` (or limits above 1.3M nodes, 3M edges and
6 GiB). See item 9 for what the graph occupies.

## 2. Loading over HTTP is slow and memory-hungry; a snapshot is not

**Seen on:** 1.14.0 (Docker, 8 GiB VM), 1.15.0 (native).

Loading the build over HTTP with `UNWIND` batches was killed for lack of
memory inside an 8 GiB Docker VM after 2,621 s. Loading only the second half
(636,023 nodes, 2.2M edges) into a server took 655 s. Writing the build as
Neo4j `apoc.export.json` lines and running `samyama convert` produces the
whole snapshot offline in 1 min 56 s (11.2 GiB peak), and importing that
snapshot takes 40 s. That is why `etl.snapshot` exists.

`samyama convert` reports dropping `edge_creation_timestamps` for every edge:
a snapshot does not store the time the engine stamps on an edge when it is
created. The build has no such time, so nothing of the data is lost;
`etl.snapshot` allows exactly that drop and fails on any other.

## 3. A hierarchy index created before the data stays empty

**Seen on:** 1.14.0.

`CREATE HIERARCHY INDEX` on an empty graph builds an index over 0 nodes, and
it does not grow as data arrives. The schema therefore puts it below an
`// @after-load` marker and the loader runs it last.

## 4. The hierarchy index declines the combined taxonomy

**Seen on:** 1.15.0.

`CREATE HIERARCHY INDEX taxonomy ON ()-[:CHILD_OF]->()` over the full graph
is declined: *"chain width 3504 exceeds cap 545 (~8·sqrt(4658)); chain space
is O(n·width) — use a 2-hop index for this poset"*. All six taxonomies (CWE,
CAPEC, ATT&CK sub-techniques, D3FEND techniques, digital artifacts, NIST
control enhancements) share `CHILD_OF`; several are multi-parent, and a
hierarchy index can be scoped only by relationship type, not by label.
Roll-up questions still answer by traversing `CHILD_OF*`, just without the
index. Whether to give each taxonomy its own relationship type is open in #4.

## 5. A procedure call cannot take its arguments from a `MATCH`

**Seen on:** 1.15.0.

```cypher
MATCH (i:Asset {kind:'internet'}), (c:Asset {id:'datacrownjewels-001'})
CALL algo.maxFlow(id(i), id(c)) YIELD max_flow RETURN max_flow
```

fails with *"Source must be integer ID"*. The call accepts only literal
internal ids, which change from one build to the next, so it cannot be part
of a published query catalog.

## 6. `algo.maxFlow` on the full graph

**Seen on:** 1.15.0, on a shared server.

Called with literal ids on the full graph, it builds its working graph from
every node and edge (`edmonds_karp` keeps a hash map per node). The server
process stopped during that call. This is being reproduced on a local engine
under a memory limit before it is reported; until then, call it only on a
small graph.

## 7. `algo.or.solve` is heuristic and writes to the graph

**Seen on:** 1.15.0 (engine source).

The solvers behind `algo.or.solve` are metaheuristics (Jaya, GWO, NSGA2 and
others); there is no exact MILP solver. The call writes its solution into
the graph, so it is routed as a write. A published catalog entry has to be
read-only and give the same answer every time, so the remediation questions
in #4 compute their answers exactly outside the engine and the catalog holds
the read-only queries that feed them.

## 8. `collect(DISTINCT x)` over nodes or relationships returns an empty list

**Seen on:** 1.15.0 and 1.17.0.

```cypher
CREATE (:T {id:'a'}), (:T {id:'b'}), (:T {id:'c'});
MATCH (t:T) RETURN count(t), size(collect(t)), size(collect(DISTINCT t)), size(collect(DISTINCT t.id))
// 3, 3, 0, 3
```

`collect(DISTINCT n)` gives `[]` for nodes and for relationships, with no
error; `collect(n)` and `collect(DISTINCT n.prop)` are correct. Any `size()`,
`reduce()` or `UNWIND` over such a list then reports zero, which reads as a
real answer. Found because two catalog questions said an upgrade fixed "0
CVEs" while their own `MATCH` required one. The catalog uses
`WITH DISTINCT r, c` followed by plain aggregates instead.

## 9. How much memory the graph occupies

**Seen on:** 1.15.0, native (not in a container), on a laptop with 31 GiB.

Each figure is the engine's resident memory (RSS, in GiB) after importing a
snapshot of the 2026-11-25 build before the standards layer (1,214,259 nodes,
2,945,450 edges) into a freshly started engine. Every row but the last is
before any index is created; the last is after the schema's indexes are
built. The same import was repeated, and the runs differ by about 10%, so
ranges are given.

| Graph | Runs | Mean |
|---|---|---|
| empty engine | 0.03 | 0.03 GiB |
| 1,214,259 nodes, no edges | 1.61, 1.77, 1.79 | 1.72 GiB |
| the same nodes and 2,945,450 edges | 2.57, 2.81, 2.80, 2.85 | 2.76 GiB |
| full graph after the schema's indexes | 4.33 | 4.33 GiB |

So an edge, with its properties (every edge carries a `source` string),
costs about 377 bytes (284-452 across runs; the difference of two rows, so
the empty engine cancels out), and a node about 1,497 bytes once the empty
engine's 0.03 GiB is subtracted (1.69 GiB over 1,214,259 nodes; 1,524 bytes
without the subtraction), most of it registry text such as the 427,567 CVE
descriptions. The indexes (constraints, lookup, full-text and vector) add
about 1.6 GiB.

## 10. Vector index: exact on small k, but not the same twice

**Seen on:** 1.15.0.

`db.index.vector.queryNodes` returned exactly the brute-force cosine top-k
(same items, same order) on every query checked by hand. Its score is
`(1 + cosine) / 2`, as is `vector.similarity.cosine`'s: a cosine of 0.734 is
reported as 0.867.

The index is rebuilt on every import, and two builds can order near-tied
results differently. With an index-backed catalog entry ("the five Sigma
rules closest to ransomware on network shares", where two rules score
0.8515 and 0.8512), `samyama verify` reported a different answer on one run
of two; another entry returned 9 rows from one build and 8 from another.
A catalog entry must answer the same way every time, so the catalog ranks
with an exact scan (`vector.similarity.cosine` over the label, under a
second for every label here), and the MCP tool `semantic_search`, where a
swapped near-tie does not matter, uses the index (about 0.15 s).

The embedding model, not the index, is what limits answer quality:
`nomic-embed-text` ranks CVE-2021-44228 75th of 1,782 for a paraphrase of
its own description (1,782 is the number of CVEs in KEV 2026.11.17, the only
CVEs embedded), and puts LSASS Memory (T1003.001, a sub-technique of OS
Credential Dumping, T1003) 11th for "stealing passwords from the memory of a
running process".

## 11. One hierarchy index per taxonomy: three of six build, and save under a third of a millisecond

**Seen on:** 1.15.0, full graph, native on a laptop.

Item 4 records that the index declines the combined `CHILD_OF` poset. Copying
each taxonomy's `CHILD_OF` edges into a relationship type of its own and
indexing each one separately (the six taxonomies of item 4; the NIST CSF 2.0
tree, single-parent and two levels deep, was not part of this measurement):

| Taxonomy | Nodes / edges | Index |
|---|---|---|
| NIST SP 800-53 control > enhancement | 1,055 / 872 | builds, nested-set |
| ATT&CK technique > sub-technique | 693 / 554 | builds, nested-set |
| D3FEND defensive techniques | 497 / 467 | builds, near-tree |
| CWE | 957 / 1,106 | declined: chain width 698 > cap 247 |
| D3FEND digital artifacts | 904 / 984 | declined: chain width 619 > cap 240 |
| CAPEC | 552 / 533 | declined: chain width 405 > cap 187 |

The three that decline are the ones with many multi-parent nodes (152, 72
and 25). Where the index builds, the planner uses it only in the shape
`MATCH (d)-[:REL*0..]->(r:Label {id: ...}) RETURN count(d)` (unlabelled
descendants, labelled root), which plans as `HierarchyRollup`; labelling `d`,
or joining the root to anything, plans as an ordinary `VarLengthExpand`.
Measured with the rollup shape (median of 15, over HTTP): 0.89-1.15 ms with
the index against 1.19-1.37 ms walking `CHILD_OF`, the same counts.

Decision: keep one `CHILD_OF` relationship (schema convention C5). At these
sizes (at most about a thousand nodes per tree) a walk is already a
millisecond, and the index saved 0.2-0.3 ms per query, in one query shape
only; per-taxonomy copies would add about 1,900 edges and a second way to
write every hierarchy query for that. Revisit if a taxonomy grows by an
order of magnitude or the planner learns to use the index for joined
shapes.

## 12. `samyama convert` to Turtle holds the whole output in memory

**Seen on:** 1.15.0.

`samyama convert cybersec-kg.sgsnap cybersec-kg.ttl` on the full graph was
killed by the kernel after 360 s at 26.5 GiB resident (recorded as 28.5 GB),
on a laptop with 31 GiB of memory, having read the snapshot of the 2026-11-25
build with the standards layer and the CTID mappings, before the CSF 2.0
layer (1,214,277 nodes, 2,951,965 edges; items 1 and 9 used the earlier
build of the same day, 1,214,259 nodes), and written nothing. The RDF export
is therefore written by `etl.rdf`, which streams from the build files.

## 13. The NLQ model call has a fixed 60 s limit

**Seen on:** 1.15.0, NLQ through a local Ollama (qwen2.5-coder 7B).

The engine stops waiting for the model after 60 s and answers `Network
error: error sending request`; no setting changes it. The built-in prompt for
this graph is about 2,200 tokens (the schema summary), which the model took
about 95 s to read on a 4-core laptop, so the first question after the model
loads always fails. The model keeps working on the abandoned request, so a
client that retries queues a second copy behind it; under load during the
100-question run this snowballed until requests waited about an hour.
Once the schema part of the prompt is cached, a question takes about 15 s.
What worked: a relay between the engine and Ollama that lets the first call
finish, so later calls hit the cache (`benchmarks/nlq/README.md`). A
configurable timeout, or warming the model at start-up, would remove the need.

## 14. An unparseable NLQ query is reported as a write

**Seen on:** 1.15.0.

`/api/nlq` rejects a generated query that does not parse, which is the safe
choice, but the message says "Generated query contains write operations or
unsafe keywords". In the 100-question run 11 queries were rejected this way
(9 answerable and 2 unanswerable questions, scored `rejected` in
`benchmarks/nlq/README.md`, not as refusals); none contained a write. They had nested `MATCH` inside `IN (...)`, a variable
used before it was bound, or a trailing semicolon. A message naming the parse
error would tell the caller (or the model, on a retry) what to fix.
