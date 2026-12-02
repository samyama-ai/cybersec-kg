import json
from pathlib import Path

import pytest

from etl.model import Graph
from etl.sources.csf import load_tree


def test_csf_tree_levels_withdrawn_and_moves(tmp_path):
    cat = {"catalog": {"metadata": {"version": "1.2.1", "last-modified": "2026-10-22"}, "groups": [
        {"id": "GV", "class": "function", "title": "GOVERN", "groups": [
            {"id": "GV.OC", "class": "category", "title": "Organizational Context", "controls": [
                {"id": "GV.OC-01", "class": "subcategory", "title": "GV.OC-01",
                 "parts": [{"prose": "The mission is understood"}]}]}]},
        {"id": "ID", "class": "function", "title": "IDENTIFY", "groups": [
            {"id": "ID.BE", "class": "category", "title": "Business Environment", "controls": [
                {"id": "ID.BE-02", "class": "subcategory", "title": "ID.BE-02",
                 "props": [{"name": "status", "value": "withdrawn"}],
                 "links": [{"href": "#GV.OC-01", "rel": "incorporated_into"}]}]}]}]}}
    f = tmp_path / "csf.json"
    f.write_text(json.dumps(cat))
    g = Graph()
    s = load_tree(g, f)
    assert (s["CSFFunction"], s["CSFCategory"], s["CSFSubcategory"]) == (2, 2, 2)
    assert ("CSFSubcategory", "GV.OC-01", "CHILD_OF", "CSFCategory", "GV.OC") in g.edges
    assert ("CSFCategory", "GV.OC", "CHILD_OF", "CSFFunction", "GV") in g.edges
    assert g.nodes[("CSFSubcategory", "GV.OC-01")]["text"] == "The mission is understood"
    assert g.nodes[("CSFSubcategory", "ID.BE-02")]["status"] == "withdrawn"
    assert g.edges[("CSFSubcategory", "ID.BE-02", "WITHDRAWN_TO", "CSFSubcategory", "GV.OC-01")]["how"] == "incorporated_into"


def _xlsx(path, rows, sheet_file="sheet7.xml", sheet_name="CSF 2.0"):
    """A minimal workbook: the CSF sheet is listed first but stored as a later file, and
    every cell is an inline string, so the reader cannot rely on position or sharedStrings."""
    import zipfile
    m = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    r = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    p = "http://schemas.openxmlformats.org/package/2006/relationships"
    def cell(ref, text):
        text = text.replace("&", "&amp;").replace("<", "&lt;")
        return f'<c r="{ref}" t="inlineStr"><is><t>{text}</t></is></c>'
    data = "".join(f'<row r="{i}">' + "".join(cell(f"{c}{i}", v) for c, v in row.items()) + "</row>"
                   for i, row in enumerate(rows, 1))
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("xl/workbook.xml", f'<workbook xmlns="{m}" xmlns:r="{r}"><sheets>'
                   f'<sheet name="{sheet_name}" r:id="rId9" sheetId="1"/><sheet name="Intro" r:id="rId1" sheetId="2"/>'
                   "</sheets></workbook>")
        z.writestr("xl/_rels/workbook.xml.rels", f'<Relationships xmlns="{p}">'
                   f'<Relationship Id="rId1" Target="worksheets/sheet1.xml"/>'
                   f'<Relationship Id="rId9" Target="worksheets/{sheet_file}"/></Relationships>')
        z.writestr("xl/worksheets/sheet1.xml", f'<worksheet xmlns="{m}"><sheetData/></worksheet>')
        z.writestr(f"xl/worksheets/{sheet_file}", f'<worksheet xmlns="{m}"><sheetData>{data}</sheetData></worksheet>')
    return path


def test_references_by_relationship_inline_strings_and_header(tmp_path, capsys):
    from etl.sources.csf import load_references
    from etl.sources.ctid import control_id
    rows = [{"B": "Category", "D": "Subcategory", "F": "Informative References"},
            {"B": "Organizational Context (GV.OC)", "F": "SP 800-53 Rev 5.1.1: PM-11"},
            {"D": "GV.OC-01: The mission is understood",
             "F": "CSF v1.1: ID.BE-02\nSP 800-53 Rev 5.1.1: PM-11\nSP 800-53 Rev 5.2.0: PM-11\nSP 800-53 Rev 5.1.1: SA-08(03)"}]
    x = _xlsx(tmp_path / "refs.xlsx", rows)
    g = Graph()
    s = load_references(g, x, control_id)
    assert s == {"subcategory_rows": 1, "control_references": 2}
    e = g.edges[("CSFSubcategory", "GV.OC-01", "REFERENCES_CONTROL", "SecurityControl", "pm-11")]
    assert e["revisions"] == ["5.1.1", "5.2.0"] and e["source"] == "nist-cprt"
    assert ("CSFSubcategory", "GV.OC-01", "REFERENCES_CONTROL", "SecurityControl", "sa-8.3") in g.edges
    assert "1 SP 800-53 references on function or category rows" in capsys.readouterr().err


def test_reference_export_errors_are_plain(tmp_path):
    import pytest
    from etl.sources.csf import _rows, load_references
    bad = tmp_path / "page.xlsx"
    bad.write_text("<html>maintenance</html>")
    with pytest.raises(ValueError, match="not an .xlsx"):
        _rows(bad)
    with pytest.raises(ValueError, match="no sheet named 'CSF 2.0'"):
        _rows(_xlsx(tmp_path / "other.xlsx", [], sheet_name="CSF 1.1"))
    with pytest.raises(ValueError, match="no header row"):
        load_references(Graph(), _xlsx(tmp_path / "nohead.xlsx", [{"A": "x"}]), lambda c: c)


def test_missing_reference_export_warns_and_loads_the_tree(tmp_path, capsys):
    from etl.sources.csf import load_csf
    oscal = tmp_path / "nist-oscal"
    oscal.mkdir()
    (oscal / "NIST_CSF_v2.0_catalog.json").write_text(json.dumps({"catalog": {"metadata": {"version": "1.2.1"},
        "groups": [{"id": "GV", "class": "function", "title": "GOVERN"}]}}))
    g = Graph()
    s = load_csf(g, oscal, tmp_path / "nist-cprt")
    assert "references" not in s and s["tree"]["CSFFunction"] == 1
    assert "loaded without its SP 800-53 references" in capsys.readouterr().err


def test_download_refuses_a_response_in_the_wrong_format(tmp_path, monkeypatch):
    """The Reference Tool serves an .xlsx under a /json/ path; an error page in its place must not
    overwrite the last good file."""
    import io

    from etl import download_data

    dest = tmp_path / "csf-2.0-informative-references.xlsx"
    dest.write_bytes(b"PK\x03\x04good")

    def answer(body):
        return lambda req, timeout: io.BytesIO(body)

    monkeypatch.setattr(download_data.urllib.request, "urlopen", answer(b"<!DOCTYPE html><p>maintenance</p>"))
    with pytest.raises(RuntimeError, match="not a .xlsx file"):
        download_data.download("https://example.invalid/json/csf/download", dest, tries=1)
    assert dest.read_bytes() == b"PK\x03\x04good" and not list(tmp_path.glob("*.part"))

    monkeypatch.setattr(download_data.urllib.request, "urlopen", answer(b"PK\x03\x04new"))
    assert download_data.download("https://example.invalid/json/csf/download", dest, tries=1)[0] == 7
    assert dest.read_bytes() == b"PK\x03\x04new"


def test_every_source_file_name_has_a_known_format_or_none():
    from etl.download_data import MAGIC, SOURCES
    suffixes = {Path(name).suffix for files in SOURCES.values() for _, name in files}
    assert suffixes <= set(MAGIC), suffixes - set(MAGIC)
