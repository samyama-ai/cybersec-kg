"""demo.demo over a fake engine: every step runs, an empty answer fails the run, and queries.cypher is current."""
import io

import pytest
from rich.console import Console

from demo import demo as D


class FakeEngine:
    def __init__(self, empty_step=None):
        self.statements, self.empty_step = [], empty_step

    def query(self, statement):
        self.statements.append(statement)
        if "RETURN count(*)" in statement:
            return ["count(*)"], [[42]]
        step = next(i for i, s in enumerate(D.STORY, start=1) if s[4] == statement)
        if step == self.empty_step:
            return ["x"], []
        return ["name", "hours", "port_1", "role", "crown_jewel"], [["log4j-core", 16, 5432, ["exploitation_technique"], True]]


def render(fn, engine):
    out = io.StringIO()
    empty = fn(Console(file=out, width=D.WIDTH), engine, False)
    return empty, out.getvalue()


@pytest.mark.parametrize("fn", [D.run_long, lambda c, e, p: D.run_steps(c, e, p, slides=False)])
def test_every_step_runs_once_and_prints_its_answer(fn):
    engine = FakeEngine()
    empty, text = render(fn, engine)
    assert empty == []
    assert [s for s in engine.statements if "count(*)" not in s] == [s[4] for s in D.STORY]
    assert "log4j-core" in text and "5432" in text and "exploitation_technique" in text and "yes" in text
    assert "synthetic" in text           # the closing lines say the enterprise is synthetic


def test_a_step_with_no_rows_is_reported():
    empty, _ = render(D.run_long, FakeEngine(empty_step=3))
    assert empty == [3]


def test_ten_steps_each_tagged_with_a_known_layer():
    assert len(D.STORY) == 10 and len({s[0] for s in D.STORY}) == 10
    assert {s[1] for s in D.STORY} <= set(D.LAYER_STYLE) == set(D.LONG_TAG)


def test_cells_read_as_a_person_would_write_them():
    assert D.cell(10.0) == "10.0" and D.cell(0.99999) == "0.99999"
    assert D.cell(1214925) == "1,214,925" and D.cell(5432, "port_3") == "5432"
    assert D.cell(None) == "-" and D.cell(False) == "no" and D.cell(["a", "b"]) == "a, b"


def test_queries_cypher_is_what_the_demo_runs(tmp_path):
    fresh = D.write_cypher(tmp_path / "q.cypher").read_text(encoding="utf-8")
    assert (D.CYPHER_PATH).read_text(encoding="utf-8") == fresh, "run python -m demo.demo --write-cypher"
