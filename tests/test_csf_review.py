"""CSF 2.0 reader: `moved_to` withdrawals, cells without a position, and the CSF vocabulary's own version."""
from __future__ import annotations

import json
import zipfile

from etl.model import Graph
from etl.sources.csf import _col_letters, _col_number, _rows, load_tree
from etl.vocabularies import add_vocabularies

M = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"


def _catalog(tmp_path):
    """Shaped like NIST_CSF_v2.0_catalog.json 1.2.1: a withdrawn subcategory and a withdrawn category
    that each moved (href without '#', as in that file), and one incorporated with '#'."""
    withdrawn = [{"name": "status", "value": "withdrawn"}]
    cat = {"catalog": {"metadata": {"version": "1.2.1", "last-modified": "2026-10-22T11:30:00.00000-00:00"}, "groups": [
        {"id": "GV", "class": "function", "title": "GOVERN", "groups": [
            {"id": "GV.OC", "class": "category", "title": "Organizational Context", "controls": [
                {"id": "GV.OC-03", "class": "subcategory", "title": "GV.OC-03"}]}]},
        {"id": "PR", "class": "function", "title": "PROTECT", "groups": [
            {"id": "PR.AA", "class": "category", "title": "Identity Management", "controls": [
                {"id": "PR.AA-01", "class": "subcategory", "title": "PR.AA-01"}]},
            {"id": "PR.AC", "class": "category", "title": "Access Control", "props": withdrawn,
             "links": [{"href": "PR.AA", "rel": "moved_to"}], "controls": [
                 {"id": "PR.AC-01", "class": "subcategory", "title": "PR.AC-01", "props": withdrawn,
                  "links": [{"href": "#PR.AA-01", "rel": "incorporated_into"}]}]}]},
        {"id": "ID", "class": "function", "title": "IDENTIFY", "groups": [
            {"id": "ID.GV", "class": "category", "title": "Governance", "props": withdrawn, "controls": [
                {"id": "ID.GV-03", "class": "subcategory", "title": "ID.GV-03", "props": withdrawn,
                 "links": [{"href": "GV.OC-03", "rel": "moved_to"}, {"href": "https://example.org", "rel": "reference"}]}]}]}]}}
    f = tmp_path / "NIST_CSF_v2.0_catalog.json"
    f.write_text(json.dumps(cat))
    return f


def test_moved_to_withdrawals_get_an_edge_at_the_right_level(tmp_path):
    g = Graph()
    s = load_tree(g, _catalog(tmp_path))
    assert s["version"] == "1.2.1"
    moved = g.edges[("CSFSubcategory", "ID.GV-03", "WITHDRAWN_TO", "CSFSubcategory", "GV.OC-03")]
    assert moved["how"] == "moved_to" and moved["source"] == "nist-oscal"
    assert g.edges[("CSFCategory", "PR.AC", "WITHDRAWN_TO", "CSFCategory", "PR.AA")]["how"] == "moved_to"
    assert g.edges[("CSFSubcategory", "PR.AC-01", "WITHDRAWN_TO", "CSFSubcategory", "PR.AA-01")]["how"] == \
        "incorporated_into"
    # a link of another kind is not a withdrawal
    assert sum(k[2] == "WITHDRAWN_TO" for k in g.edges) == 3
    assert g.nodes[("CSFSubcategory", "ID.GV-03")]["status"] == "withdrawn"
    assert g.nodes[("CSFCategory", "PR.AC")]["status"] == "withdrawn"
    assert g.nodes[("CSFSubcategory", "GV.OC-03")]["status"] == "active"


def _sheet(tmp_path, rows_xml):
    path = tmp_path / "refs.xlsx"
    r = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    p = "http://schemas.openxmlformats.org/package/2006/relationships"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("xl/workbook.xml", f'<workbook xmlns="{M}" xmlns:r="{r}"><sheets>'
                   f'<sheet name="CSF 2.0" r:id="rId1" sheetId="1"/></sheets></workbook>')
        z.writestr("xl/_rels/workbook.xml.rels", f'<Relationships xmlns="{p}">'
                   f'<Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>')
        z.writestr("xl/worksheets/sheet1.xml", f'<worksheet xmlns="{M}"><sheetData>{rows_xml}</sheetData></worksheet>')
    return path


def _c(text, ref=None):
    at = f' r="{ref}"' if ref else ""
    return f'<c{at} t="inlineStr"><is><t>{text}</t></is></c>'


def test_cells_without_a_reference_take_the_next_column(tmp_path):
    rows = (f'<row r="1">{_c("Function")}{_c("Category")}{_c("Subcategory")}</row>'        # no `r` at all: A, B, C
            f'<row r="2">{_c("x", "B2")}{_c("y")}{_c("z", "F2")}{_c("w")}</row>'             # B, then C; F, then G
            f'<row>{_c("only")}</row>'                                                     # first cell: A
            f'<row r="4"><c r="Z4"><v>1</v></c><c><v>2</v></c></row>')                     # Z, then AA
    assert _rows(_sheet(tmp_path, rows)) == [{"A": "Function", "B": "Category", "C": "Subcategory"},
                                             {"B": "x", "C": "y", "F": "z", "G": "w"},
                                             {"A": "only"}, {"Z": "1", "AA": "2"}]


def test_column_letters_round_trip():
    assert [_col_number(x) for x in ("A", "Z", "AA", "AZ", "BA", "ZZ", "AAA")] == [1, 26, 27, 52, 53, 702, 703]
    assert all(_col_letters(_col_number(x)) == x for x in ("A", "Z", "AA", "AZ", "BA", "ZZ", "AAA"))


def test_csf_vocabulary_has_its_own_version_and_no_node_without_csf():
    g = Graph()
    g.node("Source", "nist-oscal")
    add_vocabularies(g, {"nist-oscal": "5.2.0"}, own_versions={"nist-csf-2": "1.2.1"})
    assert g.nodes[("Vocabulary", "nist-csf-2")]["version"] == "1.2.1"
    assert g.nodes[("Vocabulary", "nist-sp-800-53")]["version"] == "5.2.0"
    assert ("Vocabulary", "nist-csf-2", "LINKS_TO", "Vocabulary", "nist-sp-800-53") in g.edges

    g = Graph()
    g.node("Source", "nist-oscal")
    out = add_vocabularies(g, {"nist-oscal": "5.2.0"}, not_loaded={"nist-csf-2"})
    assert not g.has("Vocabulary", "nist-csf-2")
    # no edge to or from a node that is not there
    assert not any("nist-csf-2" in (k[1], k[4]) for k in g.edges)
    assert g.has("Vocabulary", "nist-sp-800-53")
    from etl.vocabularies import LINKS, VOCABULARIES
    assert out == {"vocabularies": len(VOCABULARIES) - 1, "links": len(LINKS) - 1}


def _stub_build(monkeypatch):
    """etl.build with every reader stubbed (nist-oscal 5.2.0, CSF tree 1.2.1) and add_vocabularies recorded."""
    import etl.build as b
    seen = []
    monkeypatch.setattr(b, "add_vocabularies", lambda g, versions, own_versions, not_loaded:
                        seen.append((versions.get("nist-oscal"), own_versions, not_loaded)) or {})
    for mod, fn in [("mitre", "load_cwe"), ("mitre", "load_capec"), ("mitre", "load_attack"), ("nvd", "load_nvd"),
                    ("exploitability", "load_kev"), ("exploitability", "load_epss"), ("osv", "load_osv"),
                    ("sigma", "load_sigma"), ("d3fend", "load_d3fend"), ("ctid", "load_ctid")]:
        monkeypatch.setattr(getattr(b, mod), fn, lambda *a, **k: {})
    monkeypatch.setattr(b.nist, "load_nist", lambda g, d: {"version": "5.2.0"})
    monkeypatch.setattr(b.csf, "load_csf", lambda g, o, c: {"tree": {"version": "1.2.1"}})
    monkeypatch.setattr(b.twin, "build_twin", lambda g: {"seed": 1})
    return seen, b


def test_build_vocabulary_versions_with_and_without_csf(tmp_path, monkeypatch):
    """build() gives nist-csf-2 the CSF tree's version, and leaves the vocabulary out without the tree."""
    seen, b = _stub_build(monkeypatch)
    raw = tmp_path / "raw"
    (raw / "nist-oscal").mkdir(parents=True)
    (raw / "manifest.json").write_text("{}")
    monkeypatch.setenv("CYBERSEC_SKIP_NVD", "1")
    b.build(raw)                                         # no CSF catalog: no CSF vocabulary
    (raw / "nist-oscal" / "NIST_CSF_v2.0_catalog.json").write_text("{}")
    b.build(raw)
    assert seen == [("5.2.0", {}, {"nist-csf-2"}), ("5.2.0", {"nist-csf-2": "1.2.1"}, set())]
