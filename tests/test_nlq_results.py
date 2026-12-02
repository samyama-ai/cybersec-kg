"""The committed NLQ results, scored by the current scorer."""
import json
from pathlib import Path

from benchmarks.nlq import rescore

RESULTS = Path(__file__).resolve().parents[1] / "benchmarks" / "nlq" / "results-qwen-nlq.json"


def test_the_committed_results_rescore_to_the_published_totals():
    d = json.loads(RESULTS.read_text(encoding="utf-8"))
    s = rescore(d)
    assert s["answerable"] == {"questions": 85, "wrong": 71, "rejected": 9, "right": 2, "infra_error": 3}
    assert s["unanswerable"] == {"questions": 15, "empty": 13, "rejected": 2}
    assert s["right"] == 2 and s["by_class"]["un"] == {"questions": 15, "right": 0}
    # the committed file is already scored this way
    assert {k: d[k] for k in ("answerable", "unanswerable", "right")} == \
        {k: s[k] for k in ("answerable", "unanswerable", "right")}
    assert d["meta"]["run_date"] == "2026-11-26" and d["meta"]["rescored"]
