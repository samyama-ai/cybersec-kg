"""demo.triage end to end, with the MCP tools it calls replaced by fixed answers.

The answers have the shapes the tools in mcp_server/tools.py return (key for key, values like the full
graph's: Log4Shell via struts2-core, a malicious npm package, a technique with no defence mapped), and
`test_fake_answers_use_the_tools_keys` checks every key they use against the tool's source, so a renamed
key in a tool fails here rather than in front of an audience.
"""
from __future__ import annotations

import inspect
import copy
import json

import pytest

from demo import triage
from mcp_server import tools as T

STRUTS = "pkg:maven/org.apache.struts/struts2-core@2.3.31"
LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
LODASH_LIB = "pkg:npm/lodash-lib@1.0.0"
PILLOW = "pkg:pypi/pillow@9.0.0"


def _finding(component, advisory, cves, kev, path, kind="vulnerability", epss=0.9):
    return {"component": component, "direct": len(path) == 1, "scope": "required", "advisory": advisory,
            "kind": kind, "summary": "...", "cves": cves, "kev": kev, "ransomware": False, "epss": epss,
            "path": path}


BLAST = {"format": "cyclonedx", "components": 7, "dependency_links": 3, "affected_components": 4,
         "malicious": [LODASH_LIB],
         "findings": [_finding(LODASH_LIB, "MAL-2024-1", [], False, [LODASH_LIB], kind="malicious-package", epss=None),
                      _finding(LOG4J, "GHSA-jfh8-c2jp-5v3q", ["CVE-2021-44228"], True, [STRUTS, LOG4J]),
                      # a second advisory naming the same CVE: printed once
                      _finding(LOG4J, "GHSA-7rjr-3q55-vv33", ["CVE-2021-44228"], True, [STRUTS, LOG4J]),
                      _finding(PILLOW, "GHSA-j7hp-h8jx-5ppr", ["CVE-2023-4863"], True, [PILLOW]),
                      _finding(STRUTS, "GHSA-xxxx", ["CVE-2017-0000"], False, [STRUTS], epss=0.1)],
         "more": 0}

CVES = {
    "CVE-2021-44228": {"found": True, "id": "CVE-2021-44228", "description": "Log4Shell", "cvss_v31": 10.0,
                       "severity": "CRITICAL", "epss": 0.944, "epss_percentile": 1.0, "in_kev": True,
                       "kev_date_added": "2021-12-10", "kev_ransomware_use": "Known", "published": "2021-12-10",
                       "status": "Analyzed", "weaknesses": [{"id": "CWE-502", "name": "Deserialization"}],
                       "advisories": ["GHSA-jfh8-c2jp-5v3q"], "affected_products": 300, "sigma_rules": [],
                       "attack_techniques": [{"technique": "T1190", "name": "Exploit Public-Facing Application",
                                              "roles": ["exploitation_technique"]},
                                             {"technique": "T1203", "name": "Exploitation for Client Execution",
                                              "roles": ["primary_impact"]}]},
    "CVE-2023-4863": {"found": True, "id": "CVE-2023-4863", "description": "libwebp", "cvss_v31": 8.8,
                      "severity": "HIGH", "epss": 0.5, "epss_percentile": 0.98, "in_kev": True,
                      "kev_date_added": "2023-09-13", "kev_ransomware_use": "Unknown", "published": "2023-09-12",
                      "status": "Analyzed", "weaknesses": [], "advisories": [], "affected_products": 10,
                      "sigma_rules": [], "attack_techniques": [
                          {"technique": "T1203", "name": "Exploitation for Client Execution",
                           "roles": ["exploitation_technique"]}]},
}


def _coverage(tid, name, defended):
    return {"found": True, "technique": tid, "name": name, "status": "active",
            "d3fend_defences": ["Network Traffic Filtering"] if defended else [], "sigma_rules": 12 if defended else 0,
            "mitigations": [], "used_by_groups": [], "nist_controls": [],
            "nist_controls_mitigating": ["AC-04"] if defended else [], "csf_outcomes": ["PR.IR-01"] if defended else []}


COVERAGE = {"T1190": _coverage("T1190", "Exploit Public-Facing Application", True),
            "T1203": _coverage("T1203", "Exploitation for Client Execution", False)}

PATHS = {"from": "internet", "targets": [
    {"asset": "datacrownjewels-002", "reachable": True, "hops": 3,
     "shortest_routes": [["internet", "web-001", "app-004", "datacrownjewels-002"]]},
    {"asset": "datacrownjewels-001", "reachable": True, "hops": 4,
     "shortest_routes": [["internet", "web-001", "app-004", "db-002", "datacrownjewels-001"]]},
    {"asset": "datacrownjewels-003", "reachable": False, "hops": None, "shortest_routes": []}]}

CUT = {"found": True, "asset": "datacrownjewels-002", "min_cut": 2, "flows_to_close": [
    {"flow": f"flow-{i:04}", "from": "app-004", "to": "datacrownjewels-002", "remediation": None, "remediations": []}
    for i in range(5)]}

PLAN = {"budget_hours": 40, "kev_only": False, "risk_removed": 116.0, "risk_total": 300.5, "hours_used": 39,
        "actions": ["rem-001", "rem-007"], "exact": True, "components_with_several_upgrades": [],
        "baselines": {"greedy_by_cvss": 30.8, "greedy_by_risk_per_hour": 101.2}, "frontier": [[39, 116.0]]}

PAPER = {"paper": "W1", "title": "Detecting JNDI injection in Java logging libraries", "year": 2022, "doi": None,
         "cited_by": 4, "duplicate_of": None, "off_topic": None, "route": "weakness", "mentions": []}
RESEARCH = {"CVE-2021-44228": {"found": True, "entry": "CVE-2021-44228", "papers_total": 3, "papers": [PAPER]},
            "CVE-2023-4863": {"found": True, "entry": "CVE-2023-4863", "papers_total": 0, "papers": []}}


@pytest.fixture
def tools(monkeypatch):
    calls = []
    client = object()

    def fake(name, answer):
        def call(c, *args, **kw):
            assert c is client
            calls.append((name, *args))
            return copy.deepcopy(answer(*args, **kw))   # the walkthrough adds to what it gets back
        monkeypatch.setattr(T, name, call)

    monkeypatch.setattr(T, "default_client", lambda: client)
    fake("sbom_blast_radius", lambda path: BLAST)
    fake("cve_lookup", lambda cve: CVES[cve])
    fake("technique_coverage", lambda tid: COVERAGE[tid])
    fake("attack_paths_to_crown_jewels", lambda: PATHS)
    fake("min_cut_to_crown_jewel", lambda asset: CUT)
    fake("pareto_remediation_plan", lambda budget: PLAN)
    fake("research_papers", lambda cve, **kw: RESEARCH[cve])
    return calls


def test_walkthrough_calls_each_tool_and_prints_its_numbers(tools, tmp_path):
    lines = []
    res = triage.run(triage.EXAMPLE, 40, out=lines.append)
    text = "\n".join(lines)
    # 1. one malicious package; KEV CVEs once per (component, CVE), with the path that pulls them in
    assert "7 components, 4 with an advisory; 1 malicious; 2 with an actively exploited CVE" in text
    assert "MALICIOUS  lodash-lib@1.0.0" in text
    assert text.count("CVE-2021-44228   (via struts2-core@2.3.31)") == 1
    assert "CVE-2023-4863    (direct)" in text and "CVE-2017-0000" not in text
    # 2. each exploited CVE looked up once; ransomware only when KEV says Known
    assert [c[1] for c in tools if c[0] == "cve_lookup"] == ["CVE-2021-44228", "CVE-2023-4863"]
    assert "CVE-2021-44228  CVSS 10.0  EPSS 0.944 ransomware" in text
    assert "CVE-2023-4863  CVSS 8.8  EPSS 0.5\n" in text + "\n"
    # 3. techniques by how many CVEs map to them, then id; a technique with nothing against it is a gap
    assert [c[1] for c in tools if c[0] == "technique_coverage"] == ["T1203", "T1190"]
    assert "GAP: no D3FEND defence; no Sigma rule; no NIST control" in text
    t1190 = next(l for l in lines if l.startswith("   T1190 "))          # step 3's line, not step 2's
    assert "D3FEND   1  Sigma   12  800-53   1  CSF   1" in t1190 and "GAP" not in t1190
    # 4. the nearest reachable crown jewel, and its cut (the first four flows, then "...")
    assert "2 of 3 crown-jewel assets are reachable from the internet" in text
    assert "nearest: datacrownjewels-002 in 3 hops: internet -> web-001 -> app-004 -> datacrownjewels-002" in text
    assert ("min_cut_to_crown_jewel", "datacrownjewels-002") in tools
    assert "closing 2 flows" in text and "flow-0003 (app-004 -> datacrownjewels-002) ..." in text
    # 5. the plan against the baselines
    assert ("pareto_remediation_plan", 40) in tools
    assert "exact plan: 116.0 of 300.5 risk removed with 2 upgrades, 39 h" in text
    assert "ranking by CVSS would remove 30.8; by risk per hour 101.2" in text
    # 2b. research: the most direct paper, only for a CVE that has one
    assert [c[1] for c in tools if c[0] == "research_papers"] == ["CVE-2021-44228", "CVE-2023-4863"]
    assert ('      research: 3 papers (paper text only); most direct: '
            '"Detecting JNDI injection in Java logging libraries" (2022), via weakness') in text
    assert text.count("      research: ") == 1
    assert set(res) == {"sbom", "blast_radius", "cves", "techniques", "attack_paths", "min_cut", "plan"}


def test_no_ctid_mapping_and_nothing_reachable(tools, monkeypatch):
    monkeypatch.setitem(CVES, "CVE-2023-4863", {**CVES["CVE-2023-4863"], "attack_techniques": []})
    unreachable = {"from": "internet", "targets": [{**t, "reachable": False, "hops": None, "shortest_routes": []}
                                                   for t in PATHS["targets"]]}
    monkeypatch.setattr(T, "attack_paths_to_crown_jewels", lambda c: unreachable)
    lines = []
    res = triage.run(triage.EXAMPLE, 40, out=lines.append)
    assert "      no CTID mapping for this CVE" in lines
    assert "   0 of 3 crown-jewel assets are reachable from the internet" in lines
    assert "min_cut" not in res and not any(c[0] == "min_cut_to_crown_jewel" for c in tools)


def test_main_writes_every_tool_result_as_json(tools, tmp_path, capsys):
    out = tmp_path / "triage.json"
    assert triage.main([str(triage.EXAMPLE), "--budget", "80", "--json", str(out)]) == 0
    data = json.loads(out.read_text())
    assert data["plan"] == PLAN and data["min_cut"] == CUT and sorted(data["techniques"]) == ["T1190", "T1203"]
    assert ("pareto_remediation_plan", 80) in tools
    assert "5. The most risk 80 engineering hours can remove (exact)" in capsys.readouterr().out


def _keys(x, out=None):
    out = set() if out is None else out
    if isinstance(x, dict):
        for k, v in x.items():
            out.add(k)
            _keys(v, out)
    elif isinstance(x, list):
        for v in x:
            _keys(v, out)
    return out


@pytest.mark.parametrize("name, answers", [
    ("sbom_blast_radius", [BLAST]), ("cve_lookup", list(CVES.values())), ("technique_coverage", list(COVERAGE.values())),
    ("attack_paths_to_crown_jewels", [PATHS]), ("min_cut_to_crown_jewel", [CUT]), ("pareto_remediation_plan", [PLAN]),
    ("research_papers", list(RESEARCH.values()))])
def test_fake_answers_use_the_tools_keys(name, answers):
    """Each key in a fake answer is spelt in the tool's source (a finding's keys, in etl.overlay.match)."""
    source = inspect.getsource(getattr(T, name))
    if name == "research_papers":
        from mcp_server import research_tool
        source += inspect.getsource(research_tool)
    if name == "sbom_blast_radius":
        from etl import overlay
        source += inspect.getsource(overlay.match)
    unknown = sorted(k for a in answers for k in _keys(a) if f'"{k}"' not in source)
    assert not unknown, f"{name}: the fake answer has keys the tool does not return: {unknown}"
