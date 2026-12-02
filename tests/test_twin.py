from etl.model import Graph
from etl.twin import build_twin


def _registry() -> Graph:
    g = Graph()
    g.node("CVE", "CVE-2024-1", in_kev=True)
    for i, eco in enumerate(["Maven", "PyPI", "npm", "Go", "crates.io"] * 4):
        pkg = f"pkg:x/p{i}"
        g.node("Package", pkg, ecosystem=eco, name=f"p{i}")
        g.node("Advisory", f"A{i}", kind="vulnerability")
        g.edge(("Advisory", f"A{i}"), "ALIASES", ("CVE", "CVE-2024-1"), source="osv")
        g.edge(("Package", pkg), "AFFECTED_BY", ("Advisory", f"A{i}"), source="osv", introduced=["1.0.0"],
               fixed=["1.2.0"], ranges='[{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}]}]')
    return g


def test_same_seed_same_company():
    a, b = _registry(), _registry()
    sa, sb = build_twin(a, seed=7), build_twin(b, seed=7)
    assert sa == sb and a.nodes == b.nodes and a.edges == b.edges
    assert sa["assets"] == 500 and sa["misconfigured_flows"] == 8


def test_vulnerability_is_computed_not_assumed():
    g = _registry()
    build_twin(g, seed=7)
    for (sl, si, rel, dl, di) in g.edges:
        if rel == "VULNERABLE_TO":
            assert g.nodes[("SBOMComponent", si)]["version"] == "1.0.0"   # 1.2.0 is the fix, never flagged
