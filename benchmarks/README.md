# Benchmarks

`catalog/cybersec.queries.json` is the verified question catalog for this KG:
100 questions in six classes, 15 of them deliberately unanswerable, each with
a difficulty label, its Cypher, and the row count and answer hash it gives on
the released snapshot. The questions are written in `catalog/questions.py`;
the query vectors of the vector class are in `catalog/query_vectors.json`
(see `catalog/vectors.py`).

Both catalog files have one entry per line. To rebuild, bless and check the
catalog against the released snapshot (engine 1.15.0):

```bash
python -m benchmarks.catalog.questions --write benchmarks/catalog/questions.json
samyama catalog-build cybersec-kg-release.sgsnap --queries benchmarks/catalog/questions.json \
    --out benchmarks/catalog/cybersec.queries.json --release
python -m benchmarks.catalog.questions --layout benchmarks/catalog/cybersec.queries.json
samyama verify cybersec-kg-release.sgsnap --queries benchmarks/catalog/cybersec.queries.json
samyama catalog-gate benchmarks/catalog/cybersec.queries.json --kg08
```

`catalog-build` writes the catalog indented; `--layout` puts it back to one
entry per line and refuses if that would change any value. `samyama verify`
reads the file as JSON, so the layout does not affect it. To try a question
on a running engine: `python -m benchmarks.catalog.questions --check
http://127.0.0.1:8080 --only sc13`.

Measured results that already exist (how far each registry-to-registry link
holds) are in [docs/bridge-audit.md](../docs/bridge-audit.md).

## Natural-language questions

[`nlq/`](nlq/) asks the same 100 questions in plain English through the
engine's NLQ endpoint and scores the answers against the catalog. First run
(local qwen2.5-coder 7B, the engine's built-in prompt): 2 of 85 answerable
questions right, 9 rejected by the engine; none of the 15 unanswerable ones
was refused or given an invented answer. Details and the failure modes are
in [nlq/README.md](nlq/README.md).
