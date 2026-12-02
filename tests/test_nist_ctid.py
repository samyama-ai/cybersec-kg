"""The NIST answers carry CTID's direct SP 800-53 -> ATT&CK mappings beside the D3FEND route."""
from mcp_server.tools import nist_control_impact, technique_coverage


class _Engine:
    def __init__(self, *answers):
        self.answers, self.queries = answers, []

    def run(self, query, params=None):
        self.queries.append(query)
        hits = [rows for key, rows in self.answers if key in query]
        assert len(hits) == 1, f"{len(hits)} fake answers match {query!r}"
        return hits[0]


def test_technique_coverage_lists_ctid_controls_separately():
    eng = _Engine(("MATCH (t:Technique {id", [["Exploitation for Client Execution", "active", ["enterprise-attack"]]]),
                  ("(d:DefensiveTechnique)-[:COUNTERS]", []), ("DETECTS]", [[0]]), ("(m:Mitigation)", [["M1"]]),
                  ("(g:ThreatGroup)", []), ("IMPLEMENTED_BY", []), ("[e:MITIGATES]", [["CM-07"], ["SI-03"]]))
    out = technique_coverage(eng, "T1203")
    assert out["nist_controls"] == []                       # the D3FEND route, unchanged
    assert out["nist_controls_mitigating"] == ["CM-07", "SI-03"]
    q = next(x for x in eng.queries if "[e:MITIGATES]" in x)
    assert "SecurityControl" in q and "e.source = 'ctid-mappings'" in q and "$id" in q


def test_control_impact_counts_ctid_techniques_separately():
    eng = _Engine(("s.baseline_low", [["AC-02", "Account Management", True, True, True]]),
                  ("e.mapping", []), ("-[:COUNTERS]->(t:Technique)", [[0, 0]]), ("[e:MITIGATES]", [[220, 152]]))
    out = nist_control_impact(eng, "ac-2")
    assert (out["techniques_countered"], out["of_which_used_by_groups"]) == (0, 0)
    assert out["ctid_mitigates"] == {"techniques": 220, "of_which_used_by_groups": 152}
    q = next(x for x in eng.queries if "[e:MITIGATES]" in x)
    assert "WITH DISTINCT t" in q and "e.source = 'ctid-mappings'" in q
