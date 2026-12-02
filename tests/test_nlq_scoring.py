"""The NLQ scorer's verdicts: what counts as right, wrong, rejected, refused and error."""
import json

from benchmarks import nlq
from benchmarks.nlq import CATALOG, asked, nlq_outcome, query_outcome, rescore, writes

VALIDATION = "Validation error: Generated query contains write operations or unsafe keywords"
DECLINE = "This question cannot be answered from the graph"


def test_an_engine_rejection_is_not_a_refusal():
    assert nlq_outcome(400, {"error": VALIDATION}) == "rejected"
    assert nlq_outcome(None, {"error": VALIDATION}) == "rejected"          # status not recorded: the message decides
    assert nlq_outcome(400, {"error": "Parse error at line 1"}) == "rejected"
    assert nlq_outcome(200, {"cypher": "MATCH (n) RETURN n"}) == "query"
    assert nlq_outcome(400, {"error": "Network error: error sending request"}) == "infra_error"
    assert nlq_outcome(0, {"error": "timeout or connection: reset"}) == "infra_error"


def test_a_refusal_is_the_model_declining_on_200_400_or_422():
    for code in (200, 400, 422):
        assert nlq_outcome(code, {"error": DECLINE}) == "refused"
    # the same words on any other status are a misconfigured or overloaded run, not the model
    for code in (0, 401, 403, 404, 429, 500, 503):
        assert nlq_outcome(code, {"error": DECLINE}) == "error"
    # the engine's own errors and messages that do not decline are errors, not refusals
    assert nlq_outcome(400, {"error": "Configuration error: NLQ_PROVIDER is not set"}) == "error"
    assert nlq_outcome(400, {"error": "LLM API error: the question cannot be answered"}) == "error"
    assert nlq_outcome(400, {"error": "NLQ is disabled for this graph"}) == "error"
    assert nlq_outcome(200, {}) == "error" and nlq_outcome(400, {"error": ""}) == "error"


def test_query_outcome():
    assert query_outcome(200, None) is None
    assert query_outcome(400, "Parse error: unexpected token") == "rejected"
    assert query_outcome(500, "Parse error: unexpected token") == "error"
    assert query_outcome(None, "not run: the generated query writes") == "error"
    assert query_outcome(400, "Query timed out") == "error"


def _fake(answers: dict, generated: dict, gold: dict):
    """A fake `post`: /api/nlq answers by question id; a generated query by its text; a catalog query
    gives its rows only when it is sent its sample parameters (a run that dropped them gets nothing)."""
    entries = {e["id"]: e for e in json.loads(CATALOG.read_text())["entries"] if e["id"] in answers}
    by_question = {asked(e): i for i, e in entries.items()}
    by_gold = {e["cypher"]: i for i, e in entries.items()}
    sent = []

    def post(url, body, timeout):
        sent.append((url, body))
        if url.endswith("/api/nlq"):
            return answers[by_question[body["question"]]]
        if body["query"] in generated:
            return 200, {"columns": ["c"], "records": generated[body["query"]]}
        i = by_gold[body["query"]]
        want = {p["name"]: p["sample"] for p in entries[i]["params"]}
        if body.get("params", {}) != want:
            return 200, {"columns": ["c"], "records": []}
        return 200, {"columns": ["c"], "records": gold[i]}
    return post, sent


def test_run_scores_answerable_questions_right_and_wrong(monkeypatch):
    answers = {"hy01": (200, {"cypher": "MATCH gen1"}), "hy02": (200, {"cypher": "MATCH gen2"}),
               "sc19": (200, {"cypher": "MATCH gen3"})}
    generated = {"MATCH gen1": [["CWE-77", "Command injection"], ["CWE-78", "OS command injection"]],
                 "MATCH gen2": [[12]], "MATCH gen3": [[186]]}
    gold = {"hy01": [["CWE-78", "OS command injection"], ["CWE-77", "Command injection"]],
            "hy02": [[46]], "sc19": [[186]]}
    post, sent = _fake(answers, generated, gold)
    monkeypatch.setattr(nlq, "post", post)
    s = nlq.run("http://x", "default", None, set(answers), 1, 1, log=lambda m: None)
    got = {r["id"]: r["result"] for r in s["results"]}
    assert got == {"hy01": "right", "hy02": "wrong", "sc19": "right"}
    assert s["answerable"] == {"questions": 3, "right": 2, "wrong": 1} and s["right"] == 2
    assert {r["id"]: r["expected_rows"] for r in s["results"]} == {"hy01": 2, "hy02": 1, "sc19": 1}
    assert all(r["nlq_status"] == 200 for r in s["results"])
    gold_calls = [b for u, b in sent if u.endswith("/api/query") and not b["query"].startswith("MATCH gen")]
    assert sorted(json.dumps(b.get("params")) for b in gold_calls) == \
        ['{"cwe": "CWE-74"}', '{"cwe": "CWE-74"}', '{"year": "2024"}']


def test_run_rejected_refused_and_misconfigured(monkeypatch):
    answers = {"hy01": (400, {"error": VALIDATION}), "hy02": (422, {"error": DECLINE}),
               "un08": (400, {"error": VALIDATION}), "un11": (400, {"error": DECLINE}),
               "un01": (404, {"error": DECLINE}), "un02": (429, {"error": DECLINE}), "un03": (403, {"error": DECLINE})}
    post, _ = _fake(answers, {}, {})
    monkeypatch.setattr(nlq, "post", post)
    s = nlq.run("http://x", "default", None, set(answers), 1, 1, log=lambda m: None)
    got = {r["id"]: r["result"] for r in s["results"]}
    assert got == {"hy01": "rejected", "hy02": "refused", "un08": "rejected", "un11": "right",
                   "un01": "error", "un02": "error", "un03": "error"}
    assert s["right"] == 1 and s["unanswerable"] == {"questions": 5, "rejected": 1, "right": 1, "error": 3}


def test_a_misconfigured_run_scores_no_refusals(monkeypatch):
    entries = [e for e in json.loads(CATALOG.read_text())["entries"] if e["unanswerable"]]
    for code, message in ((404, "Not Found"), (401, "unauthorised"), (403, "forbidden"), (429, "too many requests"),
                          (400, "Configuration error: NLQ_PROVIDER is not set")):
        monkeypatch.setattr(nlq, "post", lambda url, body, timeout: (code, {"error": message}))
        s = nlq.run("http://x", "default", None, {e["id"] for e in entries}, 1, 1, log=lambda m: None)
        assert s["unanswerable"] == {"questions": 15, "error": 15} and s["right"] == 0, code


def test_rescore_keeps_the_verdict_of_a_query_that_ran():
    r = {"id": "hy01", "class": "hy", "difficulty": "easy", "unanswerable": False, "nlq_seconds": 1,
         "cypher": "MATCH (n) RETURN n", "nlq_error": None, "query_error": None, "result": "right"}
    old_refusal = {**r, "id": "un08", "class": "un", "unanswerable": True, "cypher": None, "nlq_error": VALIDATION}
    s = rescore({"results": [r, old_refusal]})
    assert [x["result"] for x in s["results"]] == ["right", "rejected"]


def test_writes_sees_a_write_hidden_between_comments():
    assert writes("MATCH (n) /* ' */ DETACH DELETE n /* ' */")
    assert writes("MATCH (n) // '\nDETACH DELETE n // '")
    assert writes("MATCH (n) /* \" */ SET n.x = 1 /* \" */")
    assert writes("MATCH (n) DETACH/**/DELETE n")
    assert writes("CALL/* */apoc.create.node(['X'], {})")
    assert writes("MATCH (n) /* never closed DETACH DELETE n")          # an open comment is not stripped
    assert not writes("MATCH (n) /* DELETE n */ RETURN n.id // SET n.x = 1")
    assert not writes("MATCH (n) WHERE n.url = 'http://x/*' RETURN n.id")
    assert not writes("MATCH (n) WHERE n.note = '/* create */' RETURN n.id")
