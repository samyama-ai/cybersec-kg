from pathlib import Path

from etl.loader import lit, schema_statements
from etl.model import Graph

ROOT = Path(__file__).resolve().parents[1]


def test_lit_escapes_and_skips_nulls():
    assert lit("it's \\ a\nb") == "'it\\'s \\\\ a\\nb'"
    assert lit({"a": 1, "b": None, "c": [True, None, 2.5]}) == "{`a`: 1, `c`: [true, 2.5]}"


def test_schema_splits_at_after_load_marker():
    before, after = schema_statements(ROOT / "schema" / "cybersec_kg.cypher")
    assert after == ["CREATE HIERARCHY INDEX taxonomy ON ()-[:CHILD_OF]->()"]
    assert not any("HIERARCHY" in s for s in before)
    assert all(s.startswith("CREATE ") for s in before)
    # one statement per `;` terminator in the file: a trailing comment must not glue two together
    text = (ROOT / "schema" / "cybersec_kg.cypher").read_text(encoding="utf-8")
    assert len(before) + len(after) == _terminators(text)
    assert all("//" not in s and s.count("CREATE ") == 1 for s in before + after)


def _terminators(cypher: str) -> int:
    """The `;`s that end a statement: outside quotes, backticks and `//` comments (counted independently of
    the loader's line-based reading)."""
    count, quote, i = 0, None, 0
    while i < len(cypher):
        ch = cypher[i]
        if quote:
            if ch == "\\" and quote != "`":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
        elif cypher.startswith("//", i):
            i = cypher.find("\n", i)
            if i < 0:
                break
        elif ch == ";":
            count += 1
        i += 1
    return count


def test_terminator_count_ignores_comments_and_strings():
    assert _terminators("CREATE INDEX ON :A(x); // b; c\nMATCH (n {u: 'a;b'}) RETURN n;\n// x;") == 2


def test_trailing_comments_end_a_statement(tmp_path):
    f = tmp_path / "s.cypher"
    f.write_text("// header\n"
                 "CREATE CONSTRAINT ON (n:A) ASSERT n.id IS UNIQUE;   // a trailing comment\n"
                 "CREATE CONSTRAINT ON (n:B) ASSERT n.id IS UNIQUE;\n"
                 "CREATE INDEX ON :C(url);  // 'quoted' in a comment\n"
                 "MATCH (n {u: 'http://x//y'}) RETURN n;\n"
                 "// @after-load\n"
                 "CREATE HIERARCHY INDEX t ON ()-[:CHILD_OF]->();  // after\n")
    before, after = schema_statements(f)
    assert before == ["CREATE CONSTRAINT ON (n:A) ASSERT n.id IS UNIQUE",
                      "CREATE CONSTRAINT ON (n:B) ASSERT n.id IS UNIQUE",
                      "CREATE INDEX ON :C(url)",
                      "MATCH (n {u: 'http://x//y'}) RETURN n"]
    assert after == ["CREATE HIERARCHY INDEX t ON ()-[:CHILD_OF]->()"]


def test_same_edge_from_two_registries_is_stored_once_with_both_asserters():
    g = Graph()
    g.edge(("CWE", "CWE-79"), "EXPLOITED_BY", ("CAPEC", "CAPEC-63"), source="mitre-cwe", asserted_by="mitre-cwe")
    g.edge(("CWE", "CWE-79"), "EXPLOITED_BY", ("CAPEC", "CAPEC-63"), source="mitre-capec", asserted_by="mitre-capec")
    assert len(g.edges) == 1
    assert next(iter(g.edges.values()))["asserted_by"] == ["mitre-cwe", "mitre-capec"]


def test_node_keeps_first_value_and_extra_labels():
    g = Graph()
    g.node("Technique", "T1059.001", also=("SubTechnique",), name="PowerShell", status="active")
    g.node("Technique", "T1059.001", name="other", domains=["enterprise-attack"])
    assert g.nodes[("Technique", "T1059.001")]["name"] == "PowerShell"
    assert g.nodes[("Technique", "T1059.001")]["domains"] == ["enterprise-attack"]
    assert g.extra_labels[("Technique", "T1059.001")] == {"SubTechnique"}


def test_kev_flag_survives_nvd_loading_first(tmp_path):
    import json
    from etl.sources.exploitability import load_kev
    g = Graph()
    g.node("CVE", "CVE-2021-44228", description="from NVD", source="nvd")
    g.nodes[("CVE", "CVE-2021-44228")].setdefault("in_kev", False)
    p = tmp_path / "kev.json"
    p.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2021-44228", "shortDescription": "from KEV",
                                                  "cwes": ["CWE-917"]}]}))
    load_kev(g, p)
    n = g.nodes[("CVE", "CVE-2021-44228")]
    assert n["in_kev"] is True and n["description"] == "from NVD" and n["source"] == "nvd"


def test_d3fend_control_ids_map_to_oscal():
    from etl.sources.d3fend import _oscal_id
    assert _oscal_id("AC-17(8)") == "ac-17.8"
    assert _oscal_id("SI-4") == "si-4"
    assert _oscal_id("not a control") is None


def test_d3fend_counters_needs_shared_or_more_specific_artifact(tmp_path):
    import json
    from etl.sources.d3fend import load_d3fend
    R = lambda b, p, t: {"@id": b, "@type": "owl:Restriction", "owl:onProperty": {"@id": p},
                         "owl:someValuesFrom": {"@id": t}}
    doc = {"@graph": [
        {"@id": "d3f:Process", "rdfs:subClassOf": {"@id": "d3f:DigitalArtifact"}},
        {"@id": "d3f:CreateProcess", "rdfs:subClassOf": {"@id": "d3f:Process"}},
        {"@id": "d3f:File", "rdfs:subClassOf": {"@id": "d3f:DigitalArtifact"}},
        {"@id": "d3f:ProcessAnalysis", "d3f:d3fend-id": "D3-PA", "d3f:analyzes": {"@id": "d3f:Process"}},
        {"@id": "d3f:T1059", "d3f:attack-id": "T1059", "rdfs:subClassOf": [{"@id": "_:b1"}]},
        R("_:b1", "d3f:invokes", "d3f:CreateProcess"),
        {"@id": "d3f:T1005", "d3f:attack-id": "T1005", "d3f:accesses": {"@id": "d3f:File"}},
    ]}
    p = tmp_path / "d3fend.json"
    p.write_text(json.dumps(doc))
    g = Graph()
    load_d3fend(g, p)
    counters = {(k[1], k[4]): v for k, v in g.edges.items() if k[2] == "COUNTERS"}
    assert set(counters) == {("D3-PA", "T1059")}          # CreateProcess is a kind of Process; File is not
    assert counters[("D3-PA", "T1059")]["via_offensive_artifact"] == "CreateProcess"


def test_sigma_tags_become_technique_and_cve_links(tmp_path):
    import zipfile
    from etl.sources.sigma import load_sigma
    rule = ("title: T\nid: 11111111-1111-1111-1111-111111111111\nstatus: test\nauthor: A\n"
            "tags:\n  - attack.execution\n  - attack.t1059.001\n  - cve.2021-44228\n"
            "logsource:\n  product: windows\ndetection:\n  sel: {a: b}\n  condition: sel\n")
    p = tmp_path / "sigma.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("sigma-master/rules/windows/r.yml", rule)
        z.writestr("sigma-master/deprecated/old.yml", rule.replace("1111-1111-1111-111111111111", "2222-2222-2222-222222222222"))
        z.writestr("sigma-master/regression_data/x.yml", rule.replace("11111111", "33333333"))
    g = Graph()
    assert load_sigma(g, p) == {"rules": 2, "skipped": 0}
    rid = "11111111-1111-1111-1111-111111111111"
    assert {(k[2], k[4]) for k in g.edges if k[1] == rid} == {("DETECTS", "T1059.001"), ("DETECTS_VULN", "CVE-2021-44228")}
    assert g.nodes[("DetectionRule", "11111111-2222-2222-2222-222222222222")]["status"] == "deprecated"
    assert g.nodes[("DetectionRule", rid)]["license"] == "DRL-1.1"


def test_osv_record_becomes_package_advisory_fix_and_alias(tmp_path):
    import json, zipfile
    from etl.sources.osv import load_osv, purl
    rec = {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2024-0001", "PYSEC-2024-1"],
           "database_specific": {"cwe_ids": ["CWE-79"]},
           "affected": [{"package": {"ecosystem": "PyPI", "name": "demo"},
                         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}]}]}
    mal = {"id": "MAL-2024-9", "affected": [{"package": {"ecosystem": "npm", "name": "evil"}, "versions": ["1.0.0"]}]}
    p = tmp_path / "PyPI.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("GHSA-aaaa-bbbb-cccc.json", json.dumps(rec))
        z.writestr("MAL-2024-9.json", json.dumps(mal))
    g = Graph()
    assert load_osv(g, [p]) == {"records": 2, "malicious": 1, "withdrawn": 0}
    rels = {(k[0], k[2], k[4]) for k in g.edges}
    assert ("Package", "AFFECTED_BY", "GHSA-aaaa-bbbb-cccc") in rels
    assert ("Advisory", "FIXED_IN", "pkg:pypi/demo@1.2.3") in rels
    assert ("Advisory", "ALIASES", "CVE-2024-0001") in rels and ("Advisory", "HAS_WEAKNESS", "CWE-79") in rels
    assert g.nodes[("Advisory", "MAL-2024-9")]["kind"] == "malicious-package"
    assert purl("Maven", "org.apache.struts:struts2-core", None) == "pkg:maven/org.apache.struts/struts2-core"


def test_nvd_version_spans_are_compact():
    from etl.sources.nvd import _span
    assert _span({"versionStartIncluding": "2.0", "versionEndExcluding": "2.5.13"}) == "[2.0, 2.5.13)"
    assert _span({"versionEndIncluding": "1.4"}) == "(*, 1.4]"
    assert _span({"criteria": "cpe:2.3:a:apache:struts:2.5.10:*:*:*:*:*:*:*"}) == "2.5.10"
    assert _span({"criteria": "cpe:2.3:a:apache:struts:*:*:*:*:*:*:*:*"}) == "*"


def test_shared_d3fend_id_gets_one_node_per_class(tmp_path):
    import json
    from etl.sources.d3fend import load_d3fend
    doc = {"@graph": [
        {"@id": "d3f:EvalMetric", "d3f:d3fend-id": "D3A-EM"},
        {"@id": "d3f:EvalMetricChild", "d3f:d3fend-id": "D3A-EM", "rdfs:subClassOf": {"@id": "d3f:EvalMetric"}},
    ]}
    p = tmp_path / "d3fend.json"
    p.write_text(json.dumps(doc))
    g = Graph()
    load_d3fend(g, p)
    child = [k for k in g.edges if k[2] == "CHILD_OF"]
    assert child == [("DefensiveTechnique", "D3A-EM/EvalMetricChild", "CHILD_OF", "DefensiveTechnique", "D3A-EM/EvalMetric")]


def test_version_of_says_none_rather_than_empty_or_raising():
    from etl.build import version_of
    # nothing loaded, an incomplete CTID file record, a manifest entry without a date: None or a value, no KeyError
    for sid in ("mitre-attack", "ctid-mappings", "opensecops-twin", "nvd"):
        assert version_of(sid, {}, {}) is None
    assert version_of("nvd", {}, {"nvd": {"a.gz": {"url": "x"}}}) is None
    files = {"k.json": {"framework": "kev"}, "n.json": {"framework": "nist_800_53", "attack_version": "16.1"}}
    assert version_of("ctid-mappings", {"ctid-mappings": {"files": files}}, {}) == "kev; nist_800_53 on ATT&CK 16.1"
    assert version_of("ctid-mappings", {"ctid-mappings": {"files": {"k.json": {}}}}, {}) is None
    full = {"framework": "kev", "framework_version": "07/28/2025", "attack_version": "16.1"}
    assert version_of("ctid-mappings", {"ctid-mappings": {"files": {"k.json": full}}}, {}) == \
        "kev 07/28/2025 on ATT&CK 16.1"
    assert version_of("mitre-attack", {"mitre-attack": {"enterprise-attack": "20.1", "objects": 3}}, {}) == \
        "enterprise 20.1"
    assert version_of("osv", {}, {"osv": {"a": {"retrieved_at": "2026-11-18T09:00:00Z"}}}) == "retrieved 2026-11-18"


def test_loader_reports_engine_errors_as_engine_errors():
    # a real HTTP server on a free local port answers 400, so no urllib internals are patched
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    import pytest

    from etl.loader import Client, EngineError

    class Refuse(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b"syntax error \xff")

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Refuse)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with pytest.raises(EngineError) as e:
            Client(f"http://127.0.0.1:{server.server_port}", "default").run("MATCH (n) RETURN n")
    finally:
        server.shutdown()
        server.server_close()
    assert e.value.status == 400 and e.value.message.startswith("syntax error") and isinstance(e.value, RuntimeError)
