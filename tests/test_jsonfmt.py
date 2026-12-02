"""The result-file format: valid JSON, the same value back, one record per line."""
import json

from benchmarks.jsonfmt import dumps, write


def test_round_trips_and_puts_each_record_on_one_line(tmp_path):
    value = {"summary": {"queries": 2, "same": [1, 2]},
             "results": [{"id": "a", "rows": 3, "nested": {"ms": 1.5}}, {"id": "b", "rows": 0, "nested": None}],
             "budgets": {"8": {"greedy": {"hours": 6, "risk": 1.25}, "exact": {"hours": 8, "risk": 2.0}}},
             "empty": {}, "none": [], "text": "é"}
    s = dumps(value)
    assert json.loads(s) == value
    lines = s.splitlines()
    assert sum('"id": "a"' in line for line in lines) == 1 and sum('"id": "b"' in line for line in lines) == 1
    narrow = dumps(value, width=40).splitlines()     # too wide for one line: each flat record gets its own
    assert '"greedy": {"hours": 6, "risk": 1.25},' in [line.strip() for line in narrow]
    assert json.loads("\n".join(narrow)) == value
    write(tmp_path / "r.json", value)
    assert json.loads((tmp_path / "r.json").read_text(encoding="utf-8")) == value


def test_a_big_dict_is_spread_out_and_a_small_one_is_not():
    big = {"k": {str(i): {"x": [i]} for i in range(40)}}
    assert len(dumps(big).splitlines()) > 40
    assert dumps({"k": {"a": {"b": 1}}}).count("\n") == 2
