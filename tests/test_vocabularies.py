import json

from etl.model import Graph
from etl.sources.ctid import ATTACK_VERSION, FRAMEWORK_VERSIONS, control_id, file_stem, load_ctid
from etl.vocabularies import LINKS, VOCABULARIES, add_vocabularies


def test_control_ids_match_the_oscal_ids():
    assert control_id("AC-02") == "ac-2"
    assert control_id("SI-04") == "si-4"
    assert control_id("AC-17(08)") == "ac-17.8"
    assert control_id("bogus") is None


def test_ctid_mappings_load_as_typed_edges(tmp_path):
    kev = {"metadata": {"mapping_framework": "kev", "mapping_framework_version": "07/28/2025",
                        "attack_version": "16.1", "last_update": "08/28/2025"},
           "mapping_objects": [
               {"capability_id": "CVE-2021-44228", "attack_object_id": "T1190", "mapping_type": "exploitation_technique",
                "capability_group": "code_execution", "status": "complete"},
               {"capability_id": "CVE-2021-44228", "attack_object_id": "T1190", "mapping_type": "primary_impact",
                "capability_group": "code_execution", "status": "complete"}]}
    nist = {"metadata": {"mapping_framework": "nist_800_53", "mapping_framework_version": "rev5",
                         "attack_version": "16.1", "last_update": "04/16/2025"},
            "mapping_objects": [
                {"capability_id": "AC-02", "attack_object_id": "T1078", "mapping_type": "mitigates", "status": "complete"},
                {"capability_id": None, "attack_object_id": "T1496.002", "mapping_type": None, "status": "non_mappable"}]}
    (tmp_path / "kev.json").write_text(json.dumps(kev))
    (tmp_path / "nist.json").write_text(json.dumps(nist))
    g = Graph()
    s = load_ctid(g, tmp_path)
    assert s["kev_cves"] == 1 and s["control_mappings"] == 1 and s["non_mappable"] == 1
    e = g.edges[("CVE", "CVE-2021-44228", "MAPS_TO_TECHNIQUE", "Technique", "T1190")]
    assert e["mapping_types"] == ["exploitation_technique", "primary_impact"] and e["source"] == "ctid-mappings"
    assert ("SecurityControl", "ac-2", "MITIGATES", "Technique", "T1078") in g.edges


def test_vocabulary_links_are_counted_from_the_graph():
    g = Graph()
    for i in ("CWE-1", "CWE-2", "CWE-3"):
        g.node("CWE", i)
    g.node("CAPEC", "CAPEC-1")
    g.edge(("CWE", "CWE-1"), "EXPLOITED_BY", ("CAPEC", "CAPEC-1"), source="mitre-cwe")
    g.edge(("CWE", "CWE-2"), "EXPLOITED_BY", ("CAPEC", "CAPEC-1"), source="mitre-capec")
    g.node("Source", "mitre-cwe")
    add_vocabularies(g, {"mitre-cwe": "5.0"})
    link = g.edges[("Vocabulary", "cwe", "LINKS_TO", "Vocabulary", "capec")]
    assert (link["edges"], link["from_nodes"], link["from_total"], link["to_nodes"]) == (2, 2, 3, 1)
    assert g.nodes[("Vocabulary", "cwe")]["version"] == "5.0"
    assert ("Vocabulary", "cwe", "READ_FROM", "Source", "mitre-cwe") in g.edges


def test_every_link_names_known_vocabularies():
    ids = {v[0] for v in VOCABULARIES}
    for frm, to, asserted, _, _ in LINKS:
        assert frm in ids and to in ids
        assert set(asserted) <= ids


def _ctid_file(tmp_path, framework="nist_800_53", version=None, attack="16.1", name="m.json", **obj):
    o = {"capability_id": "AC-02", "attack_object_id": "T1078", "mapping_type": "mitigates", "status": "complete", **obj}
    (tmp_path / name).write_text(json.dumps({
        "metadata": {"mapping_framework": framework, "attack_version": attack, "last_update": "x",
                     "mapping_framework_version": version or FRAMEWORK_VERSIONS.get(framework, "x")},
        "mapping_objects": [o]}))
    return tmp_path


def test_ctid_stops_on_what_it_does_not_know(tmp_path):
    import pytest
    kev = {"framework": "kev", "capability_id": "CVE-2021-44228", "mapping_type": "primary_impact"}
    for kw in [{"framework": "cis_controls"}, {"status": "in_review"}, {"capability_id": "AC_2"},
               {"mapping_type": "primary_impact"},                  # a KEV type in the NIST file
               {**kev, "mapping_type": "mitigates"},                # a NIST type in the KEV file
               {**kev, "capability_id": "log4shell"},               # not a CVE id
               {"attack_object_id": "T1078'"}, {"attack_object_id": None}, {"attack_object_id": "TA0001"},
               {"version": "rev4"}, {**kev, "version": "01/01/2026"},   # another mapping version
               {"attack": "17.0"}]:                                 # written against another ATT&CK
        with pytest.raises(ValueError):
            load_ctid(Graph(), _ctid_file(tmp_path, **kw))
    load_ctid(Graph(), _ctid_file(tmp_path, **kev))                 # the same, valid, loads


def test_ctid_refuses_an_empty_folder_and_counts_rows_not_edges(tmp_path):
    import pytest
    with pytest.raises(ValueError, match="no CTID mapping files"):
        load_ctid(Graph(), tmp_path)
    # CTID lists some (control, technique) pairs twice (50 in the 2025 NIST file): one edge, two rows counted
    o = {"capability_id": "AC-02", "attack_object_id": "T1078", "mapping_type": "mitigates", "status": "complete"}
    (tmp_path / "m.json").write_text(json.dumps({
        "metadata": {"mapping_framework": "nist_800_53", "mapping_framework_version": "rev5", "attack_version": "16.1",
                     "last_update": "x"}, "mapping_objects": [o, dict(o)]}))
    g = Graph()
    assert load_ctid(g, tmp_path)["control_mappings"] == 2
    assert [k for k in g.edges if k[2] == "MITIGATES"] == [("SecurityControl", "ac-2", "MITIGATES", "Technique", "T1078")]


def test_ctid_kev_and_control_edges_carry_attack_version_the_same_way(tmp_path):
    g = Graph()
    _ctid_file(tmp_path, name="a.json")
    load_ctid(g, _ctid_file(tmp_path, framework="kev", name="b.json", capability_id="CVE-2021-44228",
                            capability_group="x", mapping_type="exploitation_technique"))
    assert g.edges[("CVE", "CVE-2021-44228", "MAPS_TO_TECHNIQUE", "Technique", "T1078")]["attack_version"] == "16.1"
    assert g.edges[("SecurityControl", "ac-2", "MITIGATES", "Technique", "T1078")]["attack_version"] == "16.1"


def test_ctid_writes_nothing_until_every_file_is_checked(tmp_path):
    import pytest
    _ctid_file(tmp_path, name="a.json")                                    # valid, and read first
    _ctid_file(tmp_path, name="b.json", attack_object_id="not-a-technique")
    g = Graph()
    with pytest.raises(ValueError, match="not-a-technique"):
        load_ctid(g, tmp_path)
    assert not g.edges and not g.nodes


def test_ctid_file_names_come_from_the_versions_the_reader_checks():
    from etl.download_data import SOURCES
    names = [n for _, n in SOURCES["ctid-mappings"]]
    assert names == [f"{file_stem('kev')}_attack-{ATTACK_VERSION}-enterprise.json",
                     f"{file_stem('kev')}_attack-{ATTACK_VERSION}-mobile.json",
                     f"{file_stem('nist_800_53')}_attack-{ATTACK_VERSION}-enterprise.json"]
    assert file_stem("kev") == "kev-07.28.2025"


def test_links_are_checked_for_unknown_and_repeated_pairs():
    import pytest
    from etl.vocabularies import check_links
    check_links()
    with pytest.raises(ValueError, match="does not list"):
        check_links(links=[("cwe", "nope", ["cwe"], ("CWE", "R", "CAPEC"), {"mitre-cwe"})])
    with pytest.raises(ValueError, match="same two"):
        check_links(links=[LINKS[0], LINKS[0]])
