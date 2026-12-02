# Natural-language questions over cybersec-kg

`python -m benchmarks.nlq` asks the catalog's 100 questions in plain English
through the engine's `POST /api/nlq`, runs the Cypher that comes back, and
compares its rows with the catalog's own answer (method in the module
docstring). `results-qwen-nlq.json` holds every question, the Cypher the model
wrote, and the verdict, under a `meta` block (run date, engine, build; what
was not recorded at the time is listed in `meta.unknown`).

## Run of 2026-11-26

Engine 1.15.0, full graph (1,214,925 nodes, 2,953,571 edges), the engine's
built-in NLQ prompt, model `qwen-nlq` (qwen2.5-coder 7B, temperature 0, at
most 200 tokens) on a local Ollama, on a laptop (4 cores, 31 GB).

```bash
NLQ_PROVIDER=ollama NLQ_MODEL=qwen-nlq NLQ_API_BASE_URL=http://127.0.0.1:11434 samyama ...   # engine
python -m benchmarks.nlq --url http://127.0.0.1:8080 --out benchmarks/nlq/results-qwen-nlq.json --model qwen-nlq
python -m benchmarks.nlq --url http://127.0.0.1:8080 --out benchmarks/nlq/results-qwen-nlq.json --rerun-infra
python -m benchmarks.nlq --out benchmarks/nlq/results-qwen-nlq.json --rescore   # 2026-12-01, no engine
```

Scored again on 2026-12-01 from the stored answers (`--rescore`), after a
review found that the scorer counted the engine's validation error as a
refusal. The totals changed from 4 right (2 answerable, 2 unanswerable
"refused") to **2 right**: the two "refusals" were rejected queries.

| | Questions | Right | Wrong rows | Rejected by the engine | Model too slow (60 s) |
|---|---:|---:|---:|---:|---:|
| Answerable | 85 | **2** | 71 | 9 | 3 |
| Unanswerable | 15 | 0 refused | 13 returned nothing | 2 | |

Right per class: supply chain 0/20, hierarchy 2/20, vector 0/15, attack
paths 0/15, remediation 0/15, unanswerable 0/15. The two right answers are one-hop questions
(the high-baseline controls per family; the children of CAPEC-66).

**What goes wrong.** Of the 71 wrong answers, 48 return no rows at all.
29 queries walk a relationship between two labels it never connects
(`(:SubTechnique)-[:MAPS_TO_TECHNIQUE]->(:CWE)`, `CVE<-[:HAS_WEAKNESS]-CWE`),
and 17 look a node up by a `name` or `description` it does not have instead
of its `id` (`Package {name: 'pillow', ecosystem: 'pypi'}`). None of the 15
vector questions uses a vector function; the model matches the phrase as a
literal property value. The 9 rejected queries did not parse; the engine
rejects them (rightly) but reports "contains write operations or unsafe
keywords" ([engine notes](../../docs/engine-notes.md), item 14). They are
counted as `rejected`, a failed generation, apart from both wrong answers
and refusals.

**Unanswerable questions.** The issue counts one as right only when it is
refused, and the scorer counts a refusal only when the model declines (an
answer with status 200, 400 or 422 whose message says the question cannot
be answered; any other status, such as 404, 401/403 or 429, is an error).
None of the 15 was refused: the engine has no way to refuse, as it always
asks the model for a query and does not pass on the model's words. Two were
rejected (the generated query did not parse); the 13 others ran and returned
nothing, which a user would read as "no such thing", so in practice all 15
were safe; none invented an answer.

**Speed.** Median 15 s a question once warm. The engine gives the model
call a fixed 60 s, and the first call (a 2,200-token prompt holding the
schema, about 95 s here) always times out, so the run goes through a relay
that lets that call finish and the model keep the schema part of the prompt
cached ([engine notes](../../docs/engine-notes.md), item 13). Three questions
whose answers are long ran past 60 s twice and are counted apart.

## What this says

With the built-in prompt, a 7B local model is not usable on a graph of 39
labels and 43 relationship types: the schema is in the prompt, and the model
still does not follow it. The 13 MCP tools and the 100 catalog queries are
the reliable way in. Worth measuring next, each against this baseline:
a larger or hosted model; a tenant system prompt with a few worked
examples from the catalog (on a named tenant; 1.15.0 accepts no NLQ
settings on `default` other than through the environment); and asking for
`id` lookups in the prompt.
