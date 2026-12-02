"""NIST Cybersecurity Framework 2.0: the core as a taxonomy, and its SP 800-53 references.

- The tree comes from NIST's OSCAL catalog (`nist-oscal/NIST_CSF_v2.0_catalog.json`,
  public domain / CC0): functions (GV, ID, PR, DE, RS, RC) -> categories (GV.OC)
  -> subcategories (GV.OC-01), as CSFFunction / CSFCategory / CSFSubcategory with
  CHILD_OF. Withdrawn subcategories stay, with `status: withdrawn` and a
  WITHDRAWN_TO edge to where NIST moved or incorporated them.
- The links to SP 800-53 come from the CSF 2.0 Reference Tool export
  (`nist-cprt/csf-2.0-informative-references.xlsx`): each subcategory's
  informative references, of which the "SP 800-53 Rev 5.x.y: AC-02" lines become
  CSFSubcategory-[:REFERENCES_CONTROL {revisions}]->SecurityControl. NIST labels
  this export user-generated from the tool, not an official publication; the
  edge says so in `basis`.

The spreadsheet is read with the standard library (zipfile + ElementTree). Python's
ElementTree does not fetch external entities, and its expat (2.4.1 or later) refuses
entity-expansion bombs, so no extra XML hardening is added.
"""
from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict
from pathlib import Path

from ..model import Graph

NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
SUB = re.compile(r"([A-Z]{2}\.[A-Z]{2}-\d{2}):")
SP80053 = re.compile(r"SP 800-53 Rev (5[\d.]*): ([A-Z]{2}-\d+(?:\(\d+\))?)")
LEVEL = {"function": "CSFFunction", "category": "CSFCategory", "subcategory": "CSFSubcategory"}


def _prop(x: dict, name: str) -> str | None:
    return next((p.get("value") for p in x.get("props", []) if p.get("name") == name), None)


def _text(x: dict) -> str | None:
    def flat(parts):
        for p in parts or []:
            if p.get("prose"):
                yield p["prose"]
            yield from flat(p.get("parts"))
    t = " ".join(flat(x.get("parts")))
    return t or None


def load_tree(g: Graph, catalog: Path) -> dict:
    c = json.loads(catalog.read_text(encoding="utf-8"))["catalog"]
    counts: dict[str, int] = defaultdict(int)

    def walk(x: dict, parent: tuple[str, str] | None):
        cls = x.get("class")
        label = LEVEL.get(cls)
        if label:
            withdrawn = any(p.get("name") == "status" and p.get("value") == "withdrawn" for p in x.get("props", [])) \
                or "Withdrawn" in (x.get("title") or "")
            g.node(label, x["id"], name=x.get("title"), text=_text(x),
                   status="withdrawn" if withdrawn else "active", source="nist-oscal")
            counts[label] += 1
            if parent:
                g.edge((label, x["id"]), "CHILD_OF", parent, source="nist-oscal")
            for link in x.get("links", []):
                if link.get("rel") in ("incorporated_into", "moved_to"):
                    tgt = link["href"].lstrip("#")
                    g.edge((label, x["id"]), "WITHDRAWN_TO", (_level_of(tgt), tgt), source="nist-oscal",
                           how=link["rel"])
            me = (label, x["id"])
        else:
            me = parent
        for k in ("groups", "controls"):
            for y in x.get(k, []):
                walk(y, me)

    walk(c, None)
    return {"version": c["metadata"].get("version"), "date": c["metadata"].get("last-modified"), **counts}


def _level_of(identifier: str) -> str:
    if "-" in identifier:
        return "CSFSubcategory"
    return "CSFCategory" if "." in identifier else "CSFFunction"


def _cell(cell, sst: list[str]) -> str | None:
    t = cell.get("t")
    if t == "inlineStr":
        node = cell.find("m:is", NS)
        return "".join(x.text or "" for x in node.iter("{%s}t" % NS["m"])) if node is not None else None
    v = cell.find("m:v", NS)
    if v is None:
        return None
    return sst[int(v.text)] if t == "s" else v.text


def _rows(xlsx: Path, sheet_name: str = "CSF 2.0") -> list[dict[str, str]]:
    """Rows of one sheet as {column letter: text}. The sheet's file is found through the
    workbook's relationships, not by its position."""
    if not zipfile.is_zipfile(xlsx):
        raise ValueError(f"{xlsx}: not an .xlsx (zip) file; the Reference Tool export may have changed format")
    with zipfile.ZipFile(xlsx) as z:
        names = set(z.namelist())
        sst = ["".join(t.text or "" for t in si.iter("{%s}t" % NS["m"]))
               for si in ET.fromstring(z.read("xl/sharedStrings.xml")).findall("m:si", NS)] \
            if "xl/sharedStrings.xml" in names else []
        sheets = {s.get("name"): s.get("{%s}id" % REL_NS)
                  for s in ET.fromstring(z.read("xl/workbook.xml")).find("m:sheets", NS)}
        if sheet_name not in sheets:
            raise ValueError(f"{xlsx}: no sheet named {sheet_name!r} (sheets: {sorted(sheets)})")
        rels = {r.get("Id"): r.get("Target") for r in ET.fromstring(z.read("xl/_rels/workbook.xml.rels"))}
        target = rels[sheets[sheet_name]]
        sheet = target.lstrip("/") if target.startswith("/") else f"xl/{target}"
        out = []
        for r in ET.fromstring(z.read(sheet)).find("m:sheetData", NS):
            vals, col = {}, 0
            for cell in r.findall("m:c", NS):
                # `r` (e.g. "F12") is optional in SpreadsheetML: a cell without it is in the column after
                # the previous cell's (the first cell of a row, in A)
                ref = re.match(r"[A-Z]+", cell.get("r") or "")
                col = _col_number(ref[0]) if ref else col + 1
                text = _cell(cell, sst)
                if text is not None:
                    vals[_col_letters(col)] = text
            out.append(vals)
    return out


def _col_number(letters: str) -> int:
    """'A' -> 1, 'Z' -> 26, 'AA' -> 27."""
    n = 0
    for ch in letters:
        n = n * 26 + ord(ch) - 64
    return n


def _col_letters(n: int) -> str:
    """1 -> 'A', 27 -> 'AA'."""
    out = ""
    while n:
        n, rem = divmod(n - 1, 26)
        out = chr(65 + rem) + out
    return out


def _columns(rows: list[dict[str, str]], xlsx: Path) -> tuple[str, str]:
    """The columns headed 'Subcategory' and 'Informative References'."""
    for vals in rows[:10]:
        by_name = {v.strip(): k for k, v in vals.items()}
        if "Subcategory" in by_name and "Informative References" in by_name:
            return by_name["Subcategory"], by_name["Informative References"]
    raise ValueError(f"{xlsx}: no header row with 'Subcategory' and 'Informative References' in the first 10 rows")


def load_references(g: Graph, xlsx: Path, control_id) -> dict:
    """REFERENCES_CONTROL edges from the subcategory rows. SP 800-53 references that sit on a
    function or category row, or name a control id that does not parse, are not linked; they are
    counted in a warning on stderr."""
    pairs: dict[tuple[str, str], set[str]] = defaultdict(set)
    rows, not_subcategory, unparsed = 0, 0, 0
    all_rows = _rows(xlsx)
    sub_col, ref_col = _columns(all_rows, xlsx)
    for vals in all_rows:
        refs = [r for r in (SP80053.match(x.strip()) for x in (vals.get(ref_col) or "").splitlines()) if r]
        m = SUB.match(vals.get(sub_col, ""))
        if not m:
            not_subcategory += len(refs)
            continue
        rows += 1
        for r in refs:
            cid = control_id(r[2])
            if cid:
                pairs[(m[1], cid)].add(r[1])
            else:
                unparsed += 1
    if not_subcategory or unparsed:
        print(f"warning: {xlsx.name}: {not_subcategory} SP 800-53 references on function or category rows "
              f"and {unparsed} with an unparsed control id were not linked", file=sys.stderr)
    for (sub, cid), revs in sorted(pairs.items()):
        g.edge(("CSFSubcategory", sub), "REFERENCES_CONTROL", ("SecurityControl", cid), source="nist-cprt",
               revisions=sorted(revs), basis="CSF 2.0 Reference Tool export (informative references)")
    return {"subcategory_rows": rows, "control_references": len(pairs)}


def load_csf(g: Graph, oscal_dir: Path, cprt_dir: Path) -> dict:
    from .ctid import control_id
    out = {"tree": load_tree(g, oscal_dir / "NIST_CSF_v2.0_catalog.json")}
    xlsx = cprt_dir / "csf-2.0-informative-references.xlsx"
    if xlsx.exists():
        out["references"] = load_references(g, xlsx, control_id)
    else:
        print(f"warning: {xlsx} not found: CSF 2.0 loaded without its SP 800-53 references", file=sys.stderr)
    return out
