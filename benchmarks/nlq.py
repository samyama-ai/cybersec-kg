"""Ask the catalog's 100 questions in plain English and score the answers.

    python -m benchmarks.nlq --url http://127.0.0.1:8080 --out benchmarks/nlq/results-qwen-nlq.json

For each catalog entry the question is sent to the engine's `POST /api/nlq`,
which turns it into read-only Cypher with the model the engine was started
with (`NLQ_PROVIDER`, `NLQ_MODEL`, `NLQ_API_BASE_URL`). The script then runs
that Cypher and the catalog's own Cypher (with its sample values) and compares
the rows.

A question with a parameter is asked with the sample value written in, worded
by hand (`ASKED`): "Which weaknesses are direct children of this CWE?" with
sample CWE-74 is asked as "Which weaknesses are direct children of CWE-74?".

Scoring, per answerable question (execution match, so a differently written
query that gives the same answer counts):

- `right`: the same rows as the catalog's answer, in any order, with columns in
  any order; extra columns are allowed if the catalog's columns are all there;
- `wrong`: the query ran and gave other rows;
- `rejected`: the engine turned the generated query down as invalid: `/api/nlq`
  answered with its validation error instead of a query (on 1.15.0 every
  query that does not parse comes back as "Validation error: Generated query
  contains write operations or unsafe keywords"), or `/api/query` refused the
  query with a parse or syntax error. A failed generation, not an answer and
  not a refusal;
- `error`: anything else that is not an answer: no response, an HTTP status
  other than 200, 400 or 422 (404, 401/403, 429, 5xx: a misconfigured or
  overloaded run, not the model), an engine error that is not about the query
  (configuration, the model's API), a query that did not run for another
  reason (timeout), or one that would write (the script refuses to run a
  generated query with a write clause, or one that calls a procedure not known
  to only read, whatever the engine's own read-only check says);
- `infra_error`: the engine could not reach the model in time (its model call
  has a fixed 60 s limit); retried once, then counted apart, not as an answer;
- `gold_error`: the catalog's own query failed, so the question is not scored
  (never seen in a run: the catalog is blessed against the same build).

Unanswerable questions (15) are scored as the issue asks: right only when
refused, that is when the model declines: an answer with status 200, 400 or
422, no query, and an error message that says the question cannot be
answered (`DECLINES`) and is none of the engine's own errors. The engine's
rejection of a generated query is `rejected`, not a refusal, and so is any
other error. On 1.15.0 no refusal can be seen: the engine asks the model for
a query and does not pass on its words, so a model that declines in words
fails the parse check and comes back `rejected`. A query that runs and
returns nothing is reported apart, as `empty`, because it is how most users
would see "no such thing"; one that returns rows is `answered`, and one that
fails to run (or would write) is `rejected` or `error` as above.

Rows are compared after rounding floats to 4 places; a boolean never equals
a number (True is not 1), and NaN equals NaN.

Every parameterised question's wording is checked before the first question
is asked, so a missing `ASKED` entry stops the run before it starts.

`nlq_seconds` covers both attempts when the model call is retried;
`median_nlq_seconds` is the upper median (the 51st of 100). `nlq_status` is
the HTTP status of the `/api/nlq` answer.

`--rescore` scores a results file again from the answers it stores (no
engine): what `/api/nlq` sent back and whether each query ran. A file written
before `nlq_status` was recorded is scored on the messages alone.
"""
from __future__ import annotations

import argparse
import http.client
import json
import math
import re
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

from benchmarks import jsonfmt
from benchmarks.meta import meta

CATALOG = Path(__file__).parent / "catalog" / "cybersec.queries.json"
INFRA = ("Network error", "error sending request", "timeout or connection")
# A generated query is run only if it reads: no clause that writes or loads.
WRITES = re.compile(r"(?<![.:\w$])(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|FOREACH|LOAD\s+CSV)\b", re.IGNORECASE)
# string literals, quoted names and comments, matched in one pass from the left, so a quote inside a
# comment does not open a string (and the reverse); an unterminated one is left in, and checked
STRINGS = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|`[^`]*`|//[^\n]*|/\*.*?\*/", re.DOTALL)
# `CALL name(...)`: a procedure call (a `CALL { ... }` subquery is checked by WRITES like the rest)
CALLS = re.compile(r"(?<![.:\w$])CALL\b\s*([^\s(]*)", re.IGNORECASE)
# Procedures that only read. Any other procedure, including a back-quoted name, counts as a write
# (the catalog's own queries call no procedure at all).
READ_PROCEDURES = re.compile(r"(db\.(labels|relationshipTypes|propertyKeys|indexes|constraints|schema\.\w+"
                             r"|index\.vector\.queryNodes)|dbms\.components)", re.IGNORECASE)


# The answers that can be a refusal (the model declining); any other status is `error`.
ANSWER_CODES = (200, 400, 422)
# The engine's own errors (its NLQError kinds); never a refusal.
ENGINE_ERRORS = re.compile(r"^\s*(LLM API|Configuration|Network|Serialization|Validation) error\b", re.IGNORECASE)
# The engine turned the query down as invalid: `rejected`.
REJECTS = re.compile(r"^\s*Validation error\b|\b(parse|syntax) error\b|\bfailed to parse\b|\bunexpected token\b",
                     re.IGNORECASE)
# What a model declining says.
DECLINES = re.compile(r"\b(cannot|can ?not|can't|unable to)\s+(be\s+)?answer(ed)?\b|\bunanswerable\b"
                      r"|\bnot\s+(in|covered\s+by)\s+the\s+(graph|schema|data)\b", re.IGNORECASE)


def nlq_outcome(code: int | None, body: dict) -> str:
    """What `/api/nlq` gave: `query`, `infra_error`, `rejected`, `refused` or `error`.
    `code` None: the status was not recorded, and the message alone decides."""
    if body.get("cypher"):
        return "query"
    err = str(body.get("error") or "")
    if any(k in err for k in INFRA):
        return "infra_error"
    if not err or (code is not None and code not in ANSWER_CODES):
        return "error"
    if REJECTS.search(err):
        return "rejected"
    if ENGINE_ERRORS.match(err) or not DECLINES.search(err):
        return "error"
    return "refused"


def query_outcome(code: int | None, error: str | None) -> str | None:
    """None if the generated query ran; `rejected` if the engine refused it as invalid; else `error`."""
    if not error:
        return None
    if error.startswith("not run:"):            # this script's own write check
        return "error"
    return "rejected" if (code is None or code in ANSWER_CODES) and REJECTS.search(error) else "error"


def writes(cypher: str) -> bool:
    """True if the query has a write clause, or calls a procedure not known to only read,
    outside its string literals, quoted names and comments."""
    s = STRINGS.sub(lambda m: " " if m.group().startswith("/") else " '' ", cypher)
    if WRITES.search(s):
        return True
    return any(not name.startswith("{") and not READ_PROCEDURES.fullmatch(name) for name in CALLS.findall(s))


def post(url: str, body: dict, timeout: float) -> tuple[int, dict]:
    """(HTTP status, JSON body); never raises: a failure comes back as {"error": ...}, status 0 if no response."""
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read())
            return e.code, body if isinstance(body, dict) else {"error": f"HTTP {e.code}"}
        except (ValueError, OSError, http.client.HTTPException):
            return e.code, {"error": f"HTTP {e.code}"}
    except (OSError, http.client.HTTPException) as e:   # timeout, refused, reset, cut-off response
        return 0, {"error": f"timeout or connection: {e}"}
    try:
        body = json.loads(raw)
    except ValueError:
        return status, {"error": f"HTTP {status}: response is not JSON"}
    return status, body if isinstance(body, dict) else {"error": f"HTTP {status}: response is not a JSON object"}


def records(res: dict) -> list:
    """The rows of an /api/query answer as lists, also when the engine sends each row as an object."""
    cols = res.get("columns") or []
    rows = []
    for r in res.get("records") or []:
        if isinstance(r, dict):
            r = [r.get(c) for c in cols] if cols else [r[k] for k in sorted(r)]
        rows.append(r)
    return rows


# The catalog's questions with their sample values written in, as a person would ask them.
# Unanswerable questions already name their (non-existent) subject.
ASKED = {
    "sc01": "Which advisories affect the package pkg:pypi/pillow?",
    "sc02": "Is CVE-2021-44228 actively exploited, and how likely is exploitation according to EPSS?",
    "sc05": "How many PyPI packages have been reported as malicious, and how many reports are there?",
    "sc06": "Which weaknesses (CWEs) are assigned to CVE-2021-44228?",
    "sc09": "Which actively exploited Microsoft CVEs are known to be used in ransomware campaigns?",
    "sc10": "How many products does CVE-2021-44228 affect, per vendor?",
    "sc11": "Which CVEs that are not yet in KEV have an EPSS score of at least 0.9?",
    "sc12": "Which ATT&CK techniques do CTID's analysts map CVE-2021-44228 to, and in what role?",
    "sc13": "In which releases was pkg:maven/org.apache.logging.log4j/log4j-core fixed, and by which advisories?",
    "sc16": "Which twin assets run a vulnerable version of pkg:maven/org.apache.struts/struts2-convention-plugin?",
    "sc19": "How many CVEs were added to the KEV catalog in 2024?",
    "sc20": "Which Sigma rules detect exploitation of CVE-2021-44228?",
    "hy01": "Which weaknesses are direct children of CWE-74?",
    "hy02": "How many weaknesses sit anywhere below CWE-74?",
    "hy03": "What are all the ancestors of CWE-89, up to the pillar?",
    "hy04": "How many actively exploited CVEs have weakness CWE-74 or a more specific one under it?",
    "hy06": "What are the sub-techniques of ATT&CK technique T1059?",
    "hy09": "Which defensive techniques are direct children of D3FEND technique D3-NTA?",
    "hy10": "How many kinds of digital artifact sit below Software in D3FEND?",
    "hy11": "What are the enhancements of NIST SP 800-53 control AC-2?",
    "hy14": "Which attack patterns are direct children of CAPEC-66?",
    "hy15": "What are the ancestors of attack pattern CAPEC-66?",
    "hy16": "Which weaknesses are members of the CWE grouping CWE-1219?",
    "hy17": "Under the D3FEND tactic Detect, how many defensive techniques are there at any depth?",
    "hy18": "Which ATT&CK techniques does defensive technique D3-NTA or any technique under it counter?",
    "hy20": "How deep is the CWE hierarchy below the pillar CWE-707, and how many weaknesses are at each depth?",
    "ap05": "Which assets can be reached from asset dmz-025 within two hops?",
    "ap13": "Which assets does asset dmz-025 open flows to directly?",
    "ap15": "On the shortest routes from the internet to the crown-jewel asset datacrownjewels-002, "
            "which assets does the attacker pass through?",
    "op04": "For the crown-jewel asset datacrownjewels-001, which actions remove all its actively exploited CVEs, "
            "and at what total cost?",
    "op06": "Which upgrades of at most 4 hours remove an actively exploited CVE?",
}


def asked(entry: dict) -> str:
    """The question as asked: with its sample values written in."""
    if entry["id"] in ASKED:
        return ASKED[entry["id"]]
    if entry["params"] and not entry["unanswerable"]:
        raise SystemExit(f"{entry['id']} has parameters but no plain-English wording in ASKED")
    return entry["question"]


def norm(v):
    """A cell as a hashable value: floats rounded to 4 places, booleans kept apart from numbers, NaN equal to NaN."""
    if isinstance(v, bool):
        return ("bool", v)        # True == 1 in Python; in an answer they are different values
    if isinstance(v, float):
        return "NaN" if math.isnan(v) else round(v, 4)
    if isinstance(v, list):
        return tuple(norm(x) for x in v)
    if isinstance(v, dict):
        return tuple(sorted((k, norm(x)) for k, x in v.items()))
    return v


def same_answer(gold: list, pred: list) -> bool:
    """Same multiset of rows, allowing reordered columns and extra predicted columns."""
    if len(gold) != len(pred):
        return False
    if not gold:
        return True
    g = [tuple(norm(v) for v in r) for r in gold]
    p = [tuple(norm(v) for v in r) for r in pred]
    gw, pw = len(g[0]), len(p[0])
    if pw < gw or any(len(r) != gw for r in g) or any(len(r) != pw for r in p):
        return False
    target = Counter(g)
    # candidate pred columns for each gold column: same multiset of values
    gcol = [Counter(r[i] for r in g) for i in range(gw)]
    pcol = [Counter(r[j] for r in p) for j in range(pw)]
    cands = [[j for j in range(pw) if pcol[j] == gcol[i]] for i in range(gw)]
    if any(not c for c in cands):
        return False

    # Try only assignments of distinct candidate columns (not every permutation of pw columns).
    def assign(i: int, used: tuple[int, ...]) -> bool:
        if i == gw:
            return Counter(tuple(r[j] for j in used) for r in p) == target
        return any(assign(i + 1, used + (j,)) for j in cands[i] if j not in used)

    return assign(0, ())


def failure(rec: dict) -> str | None:
    """The verdict when no answer came back or the generated query did not run; None if it ran.

    A refusal is right for an unanswerable question and `refused` (not an answer) for an answerable one."""
    got = nlq_outcome(rec.get("nlq_status"), {"cypher": rec["cypher"], "error": rec["nlq_error"]})
    if got == "query":
        return query_outcome(rec.get("query_status"), rec.get("query_error"))
    if got == "refused":
        return "right" if rec["unanswerable"] else "refused"
    return got


def rescore(previous: dict) -> dict:
    """`previous` scored again from the answers it stores: a query that ran keeps its verdict (its rows
    were compared when it ran); every other verdict is decided again by `failure`."""
    return summarise([{**r, "result": failure(r) or r["result"]} for r in previous["results"]])


def run(url: str, graph: str, limit: int | None, only: set[str] | None, nlq_timeout: float,
        query_timeout: float, log=None) -> dict:
    log = log or (lambda msg: print(msg, flush=True))
    entries = json.loads(CATALOG.read_text())["entries"]
    if only:
        entries = [e for e in entries if e["id"] in only]
    entries = entries[:limit] if limit else entries
    questions = {e["id"]: asked(e) for e in entries}   # a missing wording stops the run before the first question
    out = []
    for e in entries:
        question = questions[e["id"]]
        params = {p["name"]: p["sample"] for p in e["params"]}
        t = time.time()
        for _attempt in range(2):
            code, nlq = post(f"{url}/api/nlq", {"question": question, "graph": graph}, nlq_timeout)
            if nlq_outcome(code, nlq) != "infra_error":
                break
        rec = {"id": e["id"], "class": e["id"][:2], "difficulty": e["difficulty"], "unanswerable": e["unanswerable"],
               "asked": question, "nlq_seconds": round(time.time() - t, 1), "nlq_status": code,
               "cypher": nlq.get("cypher"),
               "nlq_error": None if nlq.get("cypher") else (nlq.get("error") or f"HTTP {code}")}
        if rec["cypher"] and writes(rec["cypher"]):
            rec["query_error"], pred = "not run: the generated query writes", []
        elif rec["cypher"]:
            qcode, res = post(f"{url}/api/query", {"query": rec["cypher"], "graph": graph}, query_timeout)
            rec["query_status"] = qcode
            rec["query_error"] = (res.get("error") or f"HTTP {qcode}") if (qcode != 200 or res.get("error")) else None
            pred = records(res)
            rec["rows"] = len(pred)
        else:
            rec["query_error"], pred = None, []
        bad = failure(rec)
        if bad:
            rec["result"] = bad
        elif e["unanswerable"]:
            rec["result"] = "empty" if not pred else "answered"
        else:
            gcode, gold = post(f"{url}/api/query", {"query": e["cypher"], "graph": graph,
                                                   **({"params": params} if params else {})}, query_timeout)
            if gcode != 200 or gold.get("error"):
                rec["gold_error"] = gold.get("error") or f"HTTP {gcode}"
                rec["result"] = "gold_error"
            else:
                rec["expected_rows"] = len(records(gold))
                rec["result"] = "right" if same_answer(records(gold), pred) else "wrong"
        out.append(rec)
        log(f"{e['id']:5} {rec['result']:10} {rec['nlq_seconds']:6.1f}s  {question[:70]}")
    return summarise(out)


def summarise(results: list[dict]) -> dict:
    ans = [r for r in results if not r["unanswerable"]]
    un = [r for r in results if r["unanswerable"]]
    by_class = {}
    for c in sorted({r["class"] for r in results}):
        rs = [r for r in results if r["class"] == c]
        by_class[c] = {"questions": len(rs), "right": sum(r["result"] == "right" for r in rs)}
    by_diff = {}
    for d in ("easy", "medium", "hard"):
        rs = [r for r in ans if r["difficulty"] == d]
        if rs:
            by_diff[d] = {"questions": len(rs), "right": sum(r["result"] == "right" for r in rs)}
    return {"questions": len(results),
            "answerable": {"questions": len(ans), **Counter(r["result"] for r in ans)},
            "unanswerable": {"questions": len(un), **Counter(r["result"] for r in un)},
            "right": sum(r["result"] == "right" for r in results),
            "by_class": by_class, "by_difficulty": by_diff,
            "median_nlq_seconds": sorted(r["nlq_seconds"] for r in results)[len(results) // 2] if results else None,
            "results": results}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ask the catalog in plain English via /api/nlq and score it")
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--graph", default="default")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--model", help="recorded in the output: the model the engine was started with")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--only", help="comma-separated entry ids")
    ap.add_argument("--nlq-timeout", type=float, default=120)
    ap.add_argument("--query-timeout", type=float, default=120)
    ap.add_argument("--rerun-infra", action="store_true",
                    help="re-ask only the questions --out records as infra_error, and merge the new answers in")
    ap.add_argument("--rescore", action="store_true",
                    help="score --out again from the answers it stores, without asking the engine")
    ap.add_argument("--build", help="recorded in meta: what the engine holds (for example the release snapshot)")
    a = ap.parse_args(argv)
    only = set(a.only.split(",")) if a.only else None
    previous = json.loads(a.out.read_text()) if (a.rerun_infra or a.rescore) else None
    head = (previous or {}).get("meta") or {}
    if a.rescore:
        s = rescore(previous)
        now = meta("benchmarks.nlq --rescore")
        head = {**head, "rescored": [*head.get("rescored", []), {k: now[k] for k in ("run_date", "git_commit")}]}
    else:
        if a.rerun_infra:
            only = {r["id"] for r in previous["results"] if r["result"] == "infra_error"}
            if not only:
                print("no infra_error entries to re-run")
                return 0
        now = meta("benchmarks.nlq", a.url, a.build, model=a.model)
        s = run(a.url.rstrip("/"), a.graph, a.limit, only, a.nlq_timeout, a.query_timeout)
        if previous:
            new = {r["id"]: {**r, "rerun": True} for r in s["results"]}
            s = summarise([new.get(r["id"], r) for r in previous["results"]])
            rerun = {k: now[k] for k in ("run_date", "git_commit", "engine")}
            head = {**head, "reruns": [*head.get("reruns", []), rerun]}
        else:
            head = now
    s = {"meta": head, "model": a.model or (previous or {}).get("model"), "catalog": str(CATALOG.name), **s}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    jsonfmt.write(a.out, s, default=str)       # one record per line
    print(json.dumps({k: v for k, v in s.items() if k != "results"}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
