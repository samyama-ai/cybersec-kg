"""research_papers: the limit, a truncated route, the cleaning marks, and no write in its queries."""
import inspect

import pytest

import mcp_server.research_tool as R
from benchmarks.nlq import writes
from mcp_server.tools import MAX_ROWS, BadArgument
from tests.test_mcp_contract import WRITE, _query_texts


def _paper(i: int, cited: int, dup=None, off=None, entry="CWE-79"):
    return [f"W{i}", f"Paper {i}", 2020, None, cited, dup, off, entry, ["xss"], "paper-text"]


class Client:
    """The existence check finds the entry; the first route of each label returns `first`, the others nothing."""

    def __init__(self, first):
        self.first, self.queries = first, []

    def run(self, query, params=None):
        self.queries.append(query)
        if query.startswith("MATCH (n:"):
            return [["CWE-79"]]
        return self.first if query == R.RESEARCH_ROUTES["CWE"][0][1] else []


@pytest.fixture(autouse=True)
def rows(monkeypatch):
    monkeypatch.setattr(R, "_rows", lambda c, q, p=None, cols=None: c.run(q, p))


def test_limit_cuts_the_list_but_not_the_counts():
    c = Client([_paper(i, cited=i) for i in range(1, 8)])
    r = R.research_papers(c, "CWE-79", limit=3)
    assert r["papers_total"] == 7 and [p["paper"] for p in r["papers"]] == ["W7", "W6", "W5"]   # most cited first
    assert r["routes"][0] == {"route": "mentions it", "links": 7, "papers": 7, "new_papers": 7, "truncated": False}
    assert len(R.research_papers(c, "CWE-79", limit="2")["papers"]) == 2       # digits are a number
    assert len(R.research_papers(c, "CWE-79", limit=0)["papers"]) == 1         # clamped up to 1
    assert len(R.research_papers(c, "CWE-79", limit=10 ** 6)["papers"]) == 7   # clamped down to MAX_ROWS
    for bad in (2.5, True, "many", None):
        with pytest.raises(BadArgument, match="limit"):
            R.research_papers(c, "CWE-79", limit=bad)


def test_limit_is_clamped_to_max_rows():
    c = Client([_paper(i, cited=i) for i in range(MAX_ROWS + 5)])
    r = R.research_papers(c, "CWE-79", limit=MAX_ROWS + 50)
    assert r["papers_total"] == MAX_ROWS + 5 and len(r["papers"]) == MAX_ROWS


def test_a_route_at_the_cap_is_marked_truncated():
    full = R.research_papers(Client([_paper(i, 1) for i in range(R.ROUTE_CAP)]), "CWE-79")
    short = R.research_papers(Client([_paper(i, 1) for i in range(R.ROUTE_CAP - 1)]), "CWE-79")
    assert full["routes"][0]["truncated"] is True and full["routes"][0]["links"] == R.ROUTE_CAP
    assert short["routes"][0]["truncated"] is False
    assert [r["truncated"] for r in full["routes"][1:]] == [False] * (len(full["routes"]) - 1)


def test_each_paper_carries_its_cleaning_marks():
    c = Client([_paper(1, 5, dup="W9"), _paper(2, 4, off=True), _paper(3, 3)])
    got = {p["paper"]: (p["duplicate_of"], p["off_topic"]) for p in R.research_papers(c, "CWE-79")["papers"]}
    assert got == {"W1": ("W9", None), "W2": (None, True), "W3": (None, None)}
    assert all("p.duplicate_of, p.off_topic" in q for _, q in R.RESEARCH_ROUTES["CWE"])


def test_no_research_query_writes():
    texts = _query_texts(inspect.getsource(R))
    assert len(texts) >= 10                                   # the scan does find the route queries
    assert [q for q in texts if WRITE.search(q)] == []
    built = [q for routes in R.RESEARCH_ROUTES.values() for _, q in routes]
    assert len(built) == 11
    assert [q for q in built if WRITE.search(q) or writes(q)] == []
