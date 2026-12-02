import json
import re

import pytest

from benchmarks.nlq import CATALOG, asked, records, same_answer, summarise, writes


def _mentions(text: str, value) -> bool:
    """`value` appears in `text` as a whole token: CWE-74 is not found in CWE-743."""
    return re.search(r"(?<![\w-])" + re.escape(str(value)) + r"(?![\w-])", text, re.IGNORECASE) is not None


def test_every_catalog_question_can_be_asked_in_plain_english():
    entries = json.loads(CATALOG.read_text())["entries"]
    assert len(entries) == 100 and sum(e["unanswerable"] for e in entries) == 15   # not vacuous
    with_params = 0
    for e in entries:
        q = asked(e)
        if e["unanswerable"]:
            continue
        assert not re.search(r"\bthis\b", q, re.IGNORECASE), (e["id"], q)   # no "this CWE" placeholder left
        for p in e["params"]:
            with_params += 1
            assert _mentions(q, p["sample"]), (e["id"], p["sample"], q)
    assert with_params > 0


def test_asked_refuses_a_parameterised_question_with_no_wording():
    with pytest.raises(SystemExit, match="zz01"):
        asked({"id": "zz01", "question": "Which children has this CWE?", "params": [{"name": "id"}],
               "unanswerable": False})
    assert asked({"id": "zz02", "question": "How many CVEs?", "params": [], "unanswerable": False}) == \
        "How many CVEs?"


def test_same_answer_ignores_row_and_column_order_and_allows_extra_columns():
    gold = [["CWE-79", 3], ["CWE-89", 5]]
    assert same_answer(gold, [[5, "CWE-89"], [3, "CWE-79"]])
    assert same_answer(gold, [["CWE-89", "SQL injection", 5], ["CWE-79", "XSS", 3]])
    assert not same_answer(gold, [["CWE-79", 3]])
    assert not same_answer(gold, [["CWE-79", 5], ["CWE-89", 3]])   # values swapped between rows
    assert same_answer([[0.123456]], [[0.12346]])                  # rounded floats
    assert same_answer([], [])


def test_same_answer_negative_and_edge_cases():
    gold = [["CWE-79", 3], ["CWE-89", 5]]
    assert not same_answer(gold, [])                                   # nothing back
    assert not same_answer([], [["CWE-79"]])                           # rows where none were expected
    assert not same_answer(gold, [["CWE-79"], ["CWE-89"]])             # a column missing
    assert not same_answer(gold, [["CWE-79", 3], ["CWE-79", 3]])       # duplicates are counted
    assert not same_answer(gold, [["CWE-79", "3"], ["CWE-89", "5"]])   # 3 is not "3"
    assert not same_answer([[0.1234]], [[0.1236]])
    assert same_answer([[["a", "b"]]], [[["a", "b"]]]) and not same_answer([[["a", "b"]]], [[["b", "a"]]])
    assert same_answer([[{"k": 1}]], [[{"k": 1}]])
    assert not same_answer(gold, [["CWE-79", 3, 1], ["CWE-89", 5]])    # ragged rows
    # a wide result with many equal columns stays fast: no search over every permutation
    wide = [[1] * 12 + [i] for i in range(3)]
    assert same_answer([[i] for i in range(3)], wide)
    assert not same_answer([[i] for i in range(3)], [[1] * 12 + [9] for _ in range(3)])


def test_records_accepts_rows_as_lists_or_objects():
    assert records({"columns": ["a", "b"], "records": [[1, 2]]}) == [[1, 2]]
    assert records({"columns": ["a", "b"], "records": [{"b": 2, "a": 1}]}) == [[1, 2]]
    assert records({"records": [{"b": 2, "a": 1}]}) == [[1, 2]]
    assert records({"error": "boom"}) == []


def test_writes_spots_write_clauses_but_not_names_or_strings():
    assert writes("MATCH (n) DETACH DELETE n")
    assert writes("match (n:CVE) set n.x = 1 return n")
    assert writes("MERGE (a:Asset {id: 'x'})")
    assert not writes("MATCH (n:CVE) WHERE n.description CONTAINS 'create a file' RETURN n.id")
    assert not writes("MATCH (a:Asset) RETURN a.offset, a.dataset SKIP 1")
    assert not writes("MATCH (n) RETURN n.set, n.`delete`")


def _r(i, cls, result, unanswerable=False, seconds=10, difficulty="easy"):
    return {"id": f"{cls}{i:02}", "class": cls, "difficulty": difficulty, "unanswerable": unanswerable,
            "result": result, "nlq_seconds": seconds}


def test_summary_counts_infrastructure_errors_apart():
    rs = [_r(1, "sc", "right"), _r(2, "sc", "infra_error", seconds=60), _r(3, "sc", "wrong", difficulty="hard"),
          _r(1, "un", "empty", unanswerable=True, seconds=9), _r(2, "un", "right", unanswerable=True)]
    s = summarise(rs)
    assert s["right"] == 2 and s["questions"] == 5
    # infra errors are neither right nor wrong, and stay out of the unanswerable counts
    assert s["answerable"] == {"questions": 3, "right": 1, "infra_error": 1, "wrong": 1}
    assert s["unanswerable"] == {"questions": 2, "empty": 1, "right": 1}
    assert s["by_class"]["sc"] == {"questions": 3, "right": 1} and s["by_class"]["un"] == {"questions": 2, "right": 1}
    assert s["by_difficulty"] == {"easy": {"questions": 2, "right": 1}, "hard": {"questions": 1, "right": 0}}
    assert s["median_nlq_seconds"] == 10


def test_summary_of_nothing():
    s = summarise([])
    assert s["questions"] == 0 and s["right"] == 0 and s["median_nlq_seconds"] is None


def test_post_never_raises(monkeypatch):
    import io
    import urllib.request

    from benchmarks import nlq

    class Resp(io.BytesIO):
        status = 200

    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout: Resp(b"<html>oops"))
    assert nlq.post("http://x", {}, 1) == (200, {"error": "HTTP 200: response is not JSON"})

    def reset(req, timeout):
        raise ConnectionResetError("reset by peer")
    monkeypatch.setattr(urllib.request, "urlopen", reset)
    code, body = nlq.post("http://x", {}, 1)
    assert code == 0 and body["error"].startswith("timeout or connection")


def test_run_scores_gold_errors_refusals_and_writes(monkeypatch):
    from benchmarks import nlq
    answers = {   # question id -> (nlq status, nlq body)
        "hy13": (200, {"cypher": "MATCH (c:CWE) RETURN c.id"}),
        "hy14": (200, {"cypher": "MATCH (c:CWE) DETACH DELETE c"}),
        "un08": (400, {"error": "Validation error: unsafe"}),
        "un11": (500, {"error": "internal"}),
    }

    by_question = {asked(e): e["id"] for e in json.loads(CATALOG.read_text())["entries"] if e["id"] in answers}

    def post(url, body, timeout):
        if url.endswith("/api/nlq"):
            return answers[by_question[body["question"]]]
        if body["query"].startswith("MATCH (c:CWE) RETURN"):
            return 200, {"columns": ["c.id"], "records": [["CWE-1"]]}
        return 400, {"error": "gold failed"}   # the catalog's own query

    monkeypatch.setattr(nlq, "post", post)
    s = nlq.run("http://x", "default", None, set(answers), 1, 1, log=lambda m: None)
    got = {r["id"]: r["result"] for r in s["results"]}
    # the engine's validation error is a failed generation, not the model declining
    assert got == {"hy13": "gold_error", "hy14": "error", "un08": "rejected", "un11": "error"}
    assert s["results"][[r["id"] for r in s["results"]].index("hy14")]["query_error"].startswith("not run")


def test_writes_treats_unknown_procedure_calls_as_writes():
    assert writes("CALL apoc.create.node(['X'], {}) YIELD node RETURN node")
    assert writes("MATCH (n) CALL apoc.refactor.rename.label('A', 'B') RETURN 1")
    assert writes("CALL `apoc`.`do`.it()")
    assert writes("CALL { MATCH (n) DETACH DELETE n }")
    assert not writes("CALL db.labels() YIELD label RETURN label")
    assert not writes("CALL db.index.vector.queryNodes('i', 5, $v) YIELD node RETURN node.id")
    assert not writes("CALL { MATCH (n:CVE) RETURN n LIMIT 1 } RETURN n.id")
    assert not writes("MATCH (n) WHERE n.note = 'CALL apoc.x()' RETURN n.call_count, n.call")


def test_same_answer_keeps_booleans_apart_from_numbers_and_nan_equal():
    assert not same_answer([[True]], [[1]])
    assert not same_answer([[False, "a"]], [[0, "a"]])
    assert same_answer([[True, 1]], [[True, 1.0]])
    assert same_answer([[float("nan")]], [[float("nan")]])


def test_asked_wording_is_checked_before_the_first_question(monkeypatch):
    from benchmarks import nlq
    entries = json.loads(CATALOG.read_text())["entries"]
    sent = []
    monkeypatch.setattr(nlq, "post", lambda url, body, timeout: sent.append(body) or (400, {"error": "no"}))
    monkeypatch.delitem(nlq.ASKED, "op06")
    with pytest.raises(SystemExit, match="op06"):
        nlq.run("http://x", "default", None, {e["id"] for e in entries[:3]} | {"op06"}, 1, 1, log=lambda m: None)
    assert sent == []


def test_unanswerable_failures_and_empty_bodies_are_errors(monkeypatch):
    from benchmarks import nlq
    answers = {
        "un01": (200, {"cypher": "MATCH (x:Nope) RETURN x.id"}),     # runs, nothing back: empty
        "un02": (200, {"cypher": "MATCH (x:Bad RETURN x"}),          # does not parse: rejected, not answered
        "un03": (200, {}),                                           # neither query nor error: not a refusal
        "un04": (200, {"cypher": "MATCH (x:CVE) RETURN x.id"}),      # rows: answered
        "un05": (200, {"cypher": "CALL apoc.create.node(['X'], {})"}),  # would write: error
    }
    by_question = {asked(e): e["id"] for e in json.loads(CATALOG.read_text())["entries"] if e["id"] in answers}

    def post(url, body, timeout):
        if url.endswith("/api/nlq"):
            return answers[by_question[body["question"]]]
        if "Bad" in body["query"]:
            return 400, {"error": "parse error"}
        return 200, {"columns": ["x.id"], "records": [["CVE-1"]] if "CVE" in body["query"] else []}

    monkeypatch.setattr(nlq, "post", post)
    s = nlq.run("http://x", "default", None, set(answers), 1, 1, log=lambda m: None)
    got = {r["id"]: r["result"] for r in s["results"]}
    assert got == {"un01": "empty", "un02": "rejected", "un03": "error", "un04": "answered", "un05": "error"}
