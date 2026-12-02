import itertools
from pathlib import Path

import pytest

from mcp_server import solvers
from mcp_server.tools import (CVE, PURL, BadArgument, _lockfile_path, as_float, as_int, by_risk_per_hour, check,
                              cve_lookup, greedy, knapsack, min_cut, min_cut_to_crown_jewel)


def test_min_cut_counts_edge_disjoint_routes():
    # internet -> a, internet -> b, a -> crown, b -> crown, a -> b: two disjoint routes, so cut 2
    edges = [("internet", "f1", "a"), ("internet", "f2", "b"), ("a", "f3", "crown"), ("b", "f4", "crown"),
             ("a", "f5", "b")]
    size, cut = min_cut(edges, "internet", "crown")
    assert size == 2 and len(cut) == 2
    remaining = [e for e in edges if e[1] not in cut]
    assert not _reaches(remaining, "internet", "crown")


def test_min_cut_of_an_unreachable_asset_is_zero():
    assert min_cut([("internet", "f1", "a")], "internet", "crown") == (0, [])


def test_min_cut_finds_the_bottleneck_not_the_first_edges():
    # three ways into a hub, one way out: the single hub -> crown flow is the cut
    edges = [("internet", f"f{i}", "hub") for i in range(3)] + [("hub", "out", "crown")]
    assert min_cut(edges, "internet", "crown") == (1, ["out"])


def _reaches(edges, s, t):
    seen, stack = {s}, [s]
    while stack:
        u = stack.pop()
        for a, _, b in edges:
            if a == u and b not in seen:
                seen.add(b)
                stack.append(b)
    return t in seen


def test_knapsack_is_exact_against_brute_force():
    items = [{"id": f"r{i}", "cost": c, "risk": v} for i, (c, v) in
             enumerate([(4, 3.0), (3, 2.5), (2, 2.0), (5, 4.1), (1, 0.4), (6, 5.0)])]
    for budget in range(0, 16):
        best = max(sum(i["risk"] for i in s) for r in range(len(items) + 1)
                   for s in itertools.combinations(items, r) if sum(i["cost"] for i in s) <= budget)
        value, chosen, frontier = knapsack(items, budget)
        assert value == pytest.approx(best)
        assert sum(i["cost"] for i in items if i["id"] in chosen) <= budget
        assert [v for _, v in frontier] == sorted(v for _, v in frontier)


def test_arguments_are_checked_before_any_query():
    assert check(" CVE-2021-44228 ", CVE, "cve_id", "x") == "CVE-2021-44228"
    for bad in ["log4shell", "CVE-2021-44228' OR 1=1 //", "CVE-21-1"]:
        with pytest.raises(BadArgument):
            check(bad, CVE, "cve_id", "x")
    with pytest.raises(BadArgument):
        check("pkg:pypi/x y", PURL, "purl", "x")


def test_min_cut_refuses_a_sink_equal_to_the_source():
    # source == sink used to loop for ever: every search "reached" the sink without an edge
    with pytest.raises(ValueError):
        min_cut([("internet", "f1", "a")], "internet", "internet")


def test_internet_is_refused_as_the_asset_before_any_query():
    with pytest.raises(BadArgument):
        min_cut_to_crown_jewel(None, "internet")


def test_non_string_arguments_get_the_plain_refusal():
    for bad in [None, 42, ["CVE-2021-44228"]]:
        with pytest.raises(BadArgument):
            cve_lookup(None, bad)


def test_ids_are_trimmed_and_cased():
    assert check(" cve-2021-44228 ", CVE, "cve_id", "x", case="upper") == "CVE-2021-44228"


def test_min_cut_counts_a_flow_with_several_ends_once():
    # f2 is one flow node with two sources (hub, internet): the query returns it as two rows
    edges = [("internet", "f1", "hub"), ("hub", "f2", "crown"), ("internet", "f2", "crown")]
    assert min_cut(edges, "internet", "crown") == (1, ["f2"])
    # one flow, two destinations, and a second way round: the cut is that flow and the other route
    edges = [("internet", "f1", "a"), ("internet", "f1", "b"), ("a", "f2", "crown"), ("b", "f3", "crown")]
    assert min_cut(edges, "internet", "crown") == (1, ["f1"])


def test_ids_and_numbers_are_ascii_only():
    for bad in ["CVE-\u0662\u0660\u0662\u0661-44228", "CVE-2021-4422\u0668"]:       # Arabic-Indic digits
        with pytest.raises(BadArgument):
            check(bad, CVE, "cve_id", "x")
    for bad in ["\u0661\u0662", "1e999", "nan", "inf", "0x10", "1_000"]:
        with pytest.raises(BadArgument):
            as_float(bad, "x", 0, 10 ** 9)
    with pytest.raises(BadArgument):
        as_int("\u0661\u0662", "x", 0, 100)


def test_numbers_have_ranges_and_keep_their_digits():
    assert as_int("9007199254740993", "x", 0, 10 ** 18) == 9007199254740993     # float() would round it
    assert as_int(" 40 ", "x", 1, 100) == 40 and as_int(40.0, "x", 1, 100) == 40
    assert as_float("0.5", "x", 0, 1) == 0.5 and as_float(1, "x", 0, 1) == 1.0
    for value, lo, hi in [(10 ** 400, 0, 1), (-1, 0, 1), (1.5, 0, 1), ("101", 1, 100), (0, 1, 100)]:
        with pytest.raises(BadArgument):                                        # no OverflowError either
            as_float(value, "x", lo, hi)
    with pytest.raises(BadArgument):
        as_int(10 ** 400, "x", 0, 100)


def test_purl_refuses_quotes_and_control_characters():
    assert check("pkg:maven/org.apache.logging.log4j/log4j-core", PURL, "purl", "x")
    assert check("pkg:npm/%40angular/core", PURL, "purl", "x")
    for bad in ["pkg:pypi/x'y", 'pkg:pypi/x"y', "pkg:pypi/x\x00y", "pkg:pypi/x\x1by", "pkg:pypi/x\\y",
                "pkg:pypi/x`y", "pkg:pypi/x@1.0"]:
        with pytest.raises(BadArgument):
            check(bad, PURL, "purl", "x")


def test_solvers_refuse_infinite_risk_and_too_many_items():
    with pytest.raises(solvers.SolverInputError, match="finite"):
        knapsack([{"id": "a", "cost": 1, "risk": float("inf")}], 4)
    many = [{"id": f"r{i}", "cost": 1, "risk": 0.1} for i in range(solvers.MAX_ITEMS + 1)]
    with pytest.raises(solvers.SolverInputError, match="more than the exact solver takes"):
        knapsack(many, 4)


def test_tie_break_margin_scales_with_the_values():
    assert not solvers._better(4000.0 + 4.6e-13, 4000.0)     # one float step at 4,000: a tie
    assert not solvers._better(5e-13, 0.0) and solvers._better(1e-6, 0.0)
    # two equal plans at a large total: the first one found is kept, whatever the summing order did
    items = [{"id": "a", "cost": 1, "risk": 1000.1}, {"id": "b", "cost": 1, "risk": 1000.1}]
    assert knapsack(items, 1) == (1000.1, ["a"], [(0, 0.0), (1, 1000.1)])


def test_sbom_root_refuses_the_home_directory_and_the_filesystem_root(monkeypatch):
    from mcp_server.tools import sbom_root
    monkeypatch.delenv("CYBERSEC_KG_SBOM_ROOT", raising=False)
    for where in [Path.home(), Path(Path.home().anchor)]:
        monkeypatch.chdir(where)
        with pytest.raises(BadArgument, match="CYBERSEC_KG_SBOM_ROOT"):
            sbom_root()
    monkeypatch.setenv("CYBERSEC_KG_SBOM_ROOT", str(Path.home()))            # said explicitly: allowed
    assert sbom_root() == Path.home().resolve()


def test_min_cut_keeps_an_empty_string_flow_id():
    # a reverse edge has no id (None); a real flow named "" must still be in the cut
    assert min_cut([("internet", "", "crown")], "internet", "crown") == (1, [""])


def _sbom_dir(tmp_path):
    root = tmp_path / "allowed"
    root.mkdir()
    lock = root / "uv.lock"
    lock.write_text("version = 1\n")
    outside = tmp_path / "other" / "uv.lock"
    outside.parent.mkdir()
    outside.write_text("version = 1\n")
    return root, lock, outside


def test_sbom_tool_reads_only_lockfiles_and_sboms(tmp_path, monkeypatch):
    root, lock, _ = _sbom_dir(tmp_path)
    monkeypatch.setenv("CYBERSEC_KG_SBOM_ROOT", str(root))
    assert _lockfile_path(str(lock)) == lock.resolve()
    secret = root / "config.yaml"
    secret.write_text("token: x\n")
    for bad in [str(secret), "/etc/passwd", "", None]:
        with pytest.raises(BadArgument):
            _lockfile_path(bad)


def test_sbom_root_defaults_to_the_working_directory(tmp_path, monkeypatch):
    root, lock, outside = _sbom_dir(tmp_path)
    monkeypatch.delenv("CYBERSEC_KG_SBOM_ROOT", raising=False)
    monkeypatch.chdir(root)
    assert _lockfile_path("uv.lock") == lock.resolve()
    with pytest.raises(BadArgument):
        _lockfile_path(str(outside))                       # a lockfile, but outside the working directory


def test_sbom_outside_and_missing_get_the_same_answer(tmp_path, monkeypatch):
    root, _, outside = _sbom_dir(tmp_path)
    monkeypatch.setenv("CYBERSEC_KG_SBOM_ROOT", str(root))
    msgs = []
    for p in [outside, tmp_path / "other" / "missing" / "uv.lock", root / "missing.cdx.json"]:
        with pytest.raises(BadArgument) as e:
            _lockfile_path(str(p))
        msgs.append(str(e.value).replace(str(p), "<path>"))
    assert len(set(msgs)) == 1                             # no "exists, but not allowed" oracle


def test_sbom_symlink_out_of_the_root_is_refused(tmp_path, monkeypatch):
    root, _, outside = _sbom_dir(tmp_path)
    monkeypatch.setenv("CYBERSEC_KG_SBOM_ROOT", str(root))
    link = root / "sub"
    link.mkdir()
    (link / "Cargo.lock").symlink_to(outside)
    with pytest.raises(BadArgument):
        _lockfile_path(str(link / "Cargo.lock"))


def test_greedy_ranking_survives_a_zero_cost_action():
    items = [{"id": "free", "cost": 0, "risk": 1.0}, {"id": "paid", "cost": 4, "risk": 2.0}]
    assert greedy(items, 4, by_risk_per_hour) == 3.0


def test_solvers_refuse_bad_budgets_and_costs():
    ok = [{"id": "a", "cost": 2, "risk": 1.0}]
    for budget in [-1, 20001, 2.5, True, "10"]:
        for solve in (lambda b: knapsack(ok, b), lambda b: greedy(ok, b, by_risk_per_hour)):
            with pytest.raises(ValueError):
                solve(budget)
    for bad in [{"cost": -1}, {"cost": 1.5}, {"cost": None}, {"risk": -0.1}, {"risk": float("nan")}]:
        with pytest.raises(ValueError):
            knapsack([{**ok[0], **bad}], 4)
    assert knapsack(ok, 0) == (0, [], [(0, 0)]) and knapsack(ok, solvers.MAX_BUDGET)[0] == 1.0


def test_greedy_and_knapsack_round_risk_the_same_way():
    # each item counts as round(risk, 9) in both; summing the raw risk, greedy said 0.0 where the DP said 0.0001
    items = [{"id": "a", "cost": 1, "risk": 0.0000499999999}]
    assert greedy(items, 1, by_risk_per_hour) == knapsack(items, 1)[0] == 0.0001


class _Fake:
    """A client that answers each query from the one (substring, rows) pair whose substring it contains."""

    def __init__(self, *answers):
        self.answers = answers
        self.queries = []

    def run(self, query, params=None):
        self.queries.append(query)
        hits = [rows for key, rows in self.answers if key in query]
        if len(hits) != 1:
            raise AssertionError(f"{len(hits)} fake answers match {query!r}")
        return hits[0]


def test_remediation_risk_counts_each_advisory_once_at_the_most_critical_asset():
    from mcp_server.tools import _remediation_items
    # one upgrade, one component run by two assets (criticality 2 and 5), two advisories
    rows = [["rem-1", 4, "c1", 2, "ADV-1", "CVE-1", 0.5, 7.0, 1], ["rem-1", 4, "c1", 5, "ADV-1", "CVE-1", 0.5, 7.0, 1],
            ["rem-1", 4, "c1", 2, "ADV-2", "CVE-2", 0.1, 5.0, 0], ["rem-1", 4, "c1", 5, "ADV-2", "CVE-2", 0.1, 5.0, 0]]
    items, shared = _remediation_items(_Fake(("RemediationAction", rows)), kev_only=False)
    assert shared == [] and len(items) == 1
    assert items[0]["risk"] == pytest.approx(0.5 * 5 + 0.1 * 5)
    assert (items[0]["cves"], items[0]["kev"], items[0]["criticality"]) == (2, 1, 5)
    # a second upgrade on the same component: the knapsack would count that risk twice
    rows.append(["rem-2", 3, "c1", 5, "ADV-1", "CVE-1", 0.5, 7.0, 1])
    assert _remediation_items(_Fake(("RemediationAction", rows)), kev_only=False)[1] == ["c1"]


def test_shortest_routes_are_all_found_and_capped():
    from mcp_server.tools import attack_paths_to_crown_jewels
    # a ladder of 12 diamonds: 2**12 shortest routes, of which 10 are listed
    flows = []
    prev = "internet"
    for i in range(12):
        flows += [[prev, f"a{i}", f"l{i}"], [prev, f"b{i}", f"r{i}"], [f"l{i}", f"c{i}", f"j{i}"], [f"r{i}", f"d{i}", f"j{i}"]]
        prev = f"j{i}"
    out = attack_paths_to_crown_jewels(_Fake(("Asset {id", [["j11"]]), ("OPENS", flows)), "j11")["targets"][0]
    assert out["hops"] == 24 and len(out["shortest_routes"]) == 10
    assert all(r[0] == "internet" and r[-1] == "j11" and len(r) == 25 for r in out["shortest_routes"])
    assert len({tuple(r) for r in out["shortest_routes"]}) == 10


def test_triage_counts_kev_cves_epss_has_not_scored():
    from mcp_server.tools import kev_epss_triage
    c = _Fake(("IS NULL", [[7]]), ("epss_score >=", [["CVE-1", True, 0.9, 9.8, "v", "p"]]))
    out = kev_epss_triage(c, 0.5)
    assert out["kev_cves_without_epss"] == 7 and out["cves"][0]["cve"] == "CVE-1"


def test_server_turns_refusals_and_unreachable_services_into_tool_errors(monkeypatch):
    import urllib.error

    from mcp_server import server
    monkeypatch.setattr(server, "_client", object())
    with pytest.raises(server.ToolError, match="bad argument"):
        server.cve_lookup("log4shell")

    def down(client, *a):
        raise urllib.error.URLError("refused")
    with pytest.raises(server.ToolError, match="could not be reached"):
        server._safe(down)


def test_server_says_the_engine_answered_with_an_error_not_unreachable(monkeypatch):
    import io
    import urllib.error

    from etl.loader import EngineError
    from mcp_server import server
    monkeypatch.setattr(server, "_client", object())

    def refused(client, *a):
        raise EngineError("unknown function foo", "RETURN foo()", 400)
    with pytest.raises(server.ToolError, match=r"answered with an error \(HTTP 400\): unknown function foo"):
        server._safe(refused)

    def ollama_404(client, *a):
        raise urllib.error.HTTPError("http://ollama/api/embed", 404, "Not Found", {}, io.BytesIO(b""))
    with pytest.raises(server.ToolError, match="answered HTTP 404"):
        server._safe(ollama_404)


def test_bad_numbers_and_flags_are_bad_arguments_not_crashes():
    from mcp_server.tools import d3fend_sigma_coverage_gap, kev_epss_triage, pareto_remediation_plan, semantic_search
    calls = [lambda: kev_epss_triage(None, "high"), lambda: kev_epss_triage(None, float("nan")),
             lambda: kev_epss_triage(None, 0.5, "false-ish"), lambda: kev_epss_triage(None, 0.5, 1),
             lambda: kev_epss_triage(None, 0.5, False, "ten"), lambda: kev_epss_triage(None, 0.5, False, None),
             lambda: pareto_remediation_plan(None, "forty"), lambda: pareto_remediation_plan(None, True),
             lambda: pareto_remediation_plan(None, 40.5), lambda: pareto_remediation_plan(None, 40, "yes"),
             lambda: d3fend_sigma_coverage_gap(None, 42), lambda: d3fend_sigma_coverage_gap(None, None, [1]),
             lambda: semantic_search(None, None), lambda: semantic_search(None, "some text", ["CWE"]),
             lambda: semantic_search(None, "some text", "CWE", "k")]
    for call in calls:
        with pytest.raises(BadArgument):
            call()


def test_string_flags_mean_what_they_say():
    from mcp_server.tools import kev_epss_triage
    for flag, want in [("false", False), ("True", True), (False, False)]:
        c = _Fake(("IS NULL", [[0]]), ("epss_score >=", []))
        assert kev_epss_triage(c, "0.5", flag, "20")["kev_only"] is want   # bool("false") would be True


def test_package_version_is_checked():
    from mcp_server.tools import package_advisories
    for bad in ["", "1.0 OR 1=1", 3, "x" * 101]:
        with pytest.raises(BadArgument):
            package_advisories(None, "pkg:pypi/pillow", bad)


def test_top_kev_lists_each_cve_once_and_ranks_nulls_explicitly():
    from mcp_server.tools import cwe_subtree_exposure
    c = _Fake(("MATCH (w:CWE {id", [["Injection", "Class", "Stable"]]), ("WITH DISTINCT d", [[3, 2, 1]]),
              ("WHERE c.in_kev = true", [["CVE-2021-1", 0.9, ["CWE-89", "CWE-74"], 0.9]]))
    out = cwe_subtree_exposure(c, "CWE-74")
    assert out["top_kev"] == [{"cve": "CVE-2021-1", "epss": 0.9, "via_cwe": ["CWE-74", "CWE-89"]}]
    q = c.queries[-1]
    assert "collect(DISTINCT d.id)" in q and "coalesce(c.epss_score, -1.0)" in q
    assert all("CHILD_OF*0..12]" in x for x in c.queries if "CHILD_OF" in x)   # bounded walk


def test_triage_ranks_missing_kev_and_cvss_explicitly():
    from mcp_server.tools import kev_epss_triage
    c = _Fake(("IS NULL", [[0]]), ("epss_score >=", [["CVE-1", False, 0.9, None, None, None, -1.0]]))
    out = kev_epss_triage(c, 0.5)
    assert out["cves"] == [{"cve": "CVE-1", "kev": False, "epss": 0.9, "cvss_v31": None, "kev_vendor": None,
                            "kev_product": None}]                       # the ranking column is not returned
    assert "coalesce(c.in_kev, false)" in c.queries[0] and "coalesce(c.cvss_v31_score, -1.0)" in c.queries[0]


def test_coverage_gap_total_is_counted_not_fetched():
    from mcp_server.tools import d3fend_sigma_coverage_gap
    c = _Fake(("OPTIONAL MATCH (g", [["T1", "a", 2], ["T2", "b", 0]]), ("count(DISTINCT t.id)", [[340]]))
    out = d3fend_sigma_coverage_gap(c, None, 1)
    assert out["total"] == 340 and len(out["gaps"]) == 1 and "LIMIT 100" in c.queries[0]


def test_min_cut_lists_every_remediation_of_a_flow():
    c = _Fake(("MATCH (a:Asset {id", [["crown"]]), ("OPENS", [["internet", "f1", "crown"]]),
              ("CLOSES", [["rem-b", "f1"], ["rem-a", "f1"]]))
    flow = min_cut_to_crown_jewel(c, "crown")["flows_to_close"][0]
    assert (flow["remediation"], flow["remediations"]) == ("rem-a", ["rem-a", "rem-b"])


def test_kev_only_criticality_comes_from_kev_advisories_only():
    from mcp_server.tools import _remediation_items
    # the non-KEV advisory sorts first and sits on a criticality-5 asset; only the KEV one counts
    rows = [["rem-1", 4, "c1", 5, "ADV-1", "CVE-1", 0.5, 7.0, 0], ["rem-1", 4, "c1", 2, "ADV-2", "CVE-2", 0.3, 5.0, 1]]
    items, _ = _remediation_items(_Fake(("RemediationAction", rows)), kev_only=True)
    assert items[0]["criticality"] == 2 and items[0]["risk"] == pytest.approx(0.3 * 2)


def test_server_main_says_what_to_install_without_the_sdk():
    import subprocess
    import sys
    code = ("import sys; sys.modules['mcp'] = None\n"
            "from mcp_server import server\n"
            "assert server.cve_lookup.__name__ == 'cve_lookup'\n"     # the module still imports
            "server.main()")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=Path(__file__).parents[1])
    assert r.returncode != 0 and "pip install 'cybersec-kg[mcp]'" in r.stderr, r.stderr
