"""The remediation tools end to end over a fake engine: what they count, and what they report."""
import itertools

import pytest

from mcp_server.tools import _remediation_items, knapsack, min_cut_to_crown_jewel, pareto_remediation_plan


class _Engine:
    """Answers each query from the one (substring, rows) pair whose substring it contains."""

    def __init__(self, *answers):
        self.answers = answers

    def run(self, query, params=None):
        hits = [rows for key, rows in self.answers if key in query]
        assert len(hits) == 1, f"{len(hits)} fake answers match {query!r}"
        return hits[0]


# What the engine returns: a row per (action, cost, component, asset criticality, advisory, CVE, EPSS, CVSS, KEV).
# rem-1 and rem-2 both upgrade c1 (run by a criticality-5 and a criticality-2 asset). rem-1 fixes CVE-1
# through two advisories, a GHSA and a PYSEC record, as OSV often publishes them. rem-3 also fixes an
# advisory with no CVE (a malicious package).
ROWS = [
    ["rem-1", 2, "c1", 5, "GHSA-1", "CVE-1", 0.9, 9.8, 1], ["rem-1", 2, "c1", 2, "GHSA-1", "CVE-1", 0.9, 9.8, 1],
    ["rem-1", 2, "c1", 5, "PYSEC-1", "CVE-1", 0.9, 9.8, 1], ["rem-1", 2, "c1", 2, "PYSEC-1", "CVE-1", 0.9, 9.8, 1],
    ["rem-2", 3, "c1", 5, "GHSA-2", "CVE-2", 0.2, 5.0, 0], ["rem-2", 3, "c1", 2, "GHSA-2", "CVE-2", 0.2, 5.0, 0],
    ["rem-3", 2, "c2", 1, "GHSA-3", "CVE-3", 0.6, 9.9, 0], ["rem-3", 2, "c2", 1, "MAL-1", None, 0.0, 0.0, 0],
]


def test_a_cve_behind_two_advisories_counts_once_end_to_end():
    out = pareto_remediation_plan(_Engine(("RemediationAction", ROWS)), 2)
    # rem-1 removes CVE-1 once: 0.9 x 5 = 4.5 (counting per advisory said 9.0); total 4.5 + 1.0 + 0.6
    assert (out["risk_removed"], out["actions"], out["hours_used"]) == (4.5, ["rem-1"], 2)
    assert out["risk_total"] == 6.1
    assert out["baselines"] == {"greedy_by_cvss": 0.6, "greedy_by_risk_per_hour": 4.5}
    assert out["exact"] is False and out["components_with_several_upgrades"] == ["c1"]
    assert out["frontier"] == [(0, 0.0), (2, 4.5)] and out["frontier_truncated"] is False

    items = {i["id"]: i for i in _remediation_items(_Engine(("RemediationAction", ROWS)), kev_only=False)[0]}
    assert (items["rem-1"]["risk"], items["rem-1"]["kev"], items["rem-1"]["cves"]) == (pytest.approx(4.5), 1, 1)
    assert items["rem-3"]["cves"] == 2                   # CVE-3, and MAL-1 keyed by its own id


def test_kev_only_counts_the_exploited_cve_once():
    out = pareto_remediation_plan(_Engine(("RemediationAction", ROWS)), 5, kev_only=True)
    assert (out["risk_removed"], out["risk_total"], out["actions"]) == (4.5, 4.5, ["rem-1"])
    items = _remediation_items(_Engine(("RemediationAction", ROWS)), kev_only=True)[0]
    assert [(i["id"], i["kev"]) for i in items] == [("rem-1", 1)]


def test_knapsack_choice_is_a_plan_worth_its_value():
    items = [{"id": f"r{i}", "cost": c, "risk": v} for i, (c, v) in
             enumerate([(4, 3.0), (3, 2.5), (2, 2.0), (5, 4.1), (1, 0.4), (6, 5.0)])]
    risk = {i["id"]: i["risk"] for i in items}
    cost = {i["id"]: i["cost"] for i in items}
    for budget in range(0, 16):
        best = max(sum(i["risk"] for i in s) for r in range(len(items) + 1)
                   for s in itertools.combinations(items, r) if sum(i["cost"] for i in s) <= budget)
        value, chosen, _ = knapsack(items, budget)
        assert value == pytest.approx(best)
        assert sum(risk[c] for c in chosen) == pytest.approx(value)      # the set chosen is worth the value
        assert sum(cost[c] for c in chosen) <= budget and len(set(chosen)) == len(chosen)


def test_a_long_frontier_is_sampled_from_both_ends():
    # 120 one-hour upgrades of risk 1 each: 121 frontier points, (0, 0) .. (120, 120)
    rows = [[f"rem-{i:03}", 1, f"c{i}", 1, f"GHSA-{i}", f"CVE-{i}", 1.0, 5.0, 0] for i in range(120)]
    out = pareto_remediation_plan(_Engine(("RemediationAction", rows)), 120)
    f = out["frontier"]
    assert out["frontier_truncated"] is True and len(f) == 50
    assert f[0] == (0, 0.0) and f[-1] == (120, 120.0)       # the cheap end is kept, not only the last 50
    hours = [h for h, _ in f]
    assert hours == sorted(set(hours)) and max(b - a for a, b in zip(hours, hours[1:])) <= 3


def test_min_cut_says_when_the_asset_is_not_reachable():
    flows = [["internet", "f1", "web"], ["web", "f2", "app"]]
    eng = lambda: _Engine(("MATCH (a:Asset {id", [["x"]]), ("OPENS", flows), ("CLOSES", []))
    out = min_cut_to_crown_jewel(eng(), "vault")
    assert (out["reachable"], out["min_cut"], out["flows_to_close"]) == (False, 0, [])
    out = min_cut_to_crown_jewel(eng(), "app")
    assert (out["reachable"], out["min_cut"]) == (True, 1)
