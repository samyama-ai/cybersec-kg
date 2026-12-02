"""In-memory graph the parsers write into, before anything touches the engine.

Nodes are keyed by (label, id); edges by (src label, src id, type, dst label,
dst id). Adding the same edge twice merges its `asserted_by` lists (schema
convention C2), so a link published by two registries is stored once and
still says who asserted it.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Graph:
    nodes: dict[tuple[str, str], dict] = field(default_factory=dict)
    extra_labels: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    edges: dict[tuple[str, str, str, str, str], dict] = field(default_factory=dict)

    def node(self, label: str, ident: str, /, *, also: tuple[str, ...] = (), **props) -> None:
        key = (label, ident)
        cur = self.nodes.setdefault(key, {"id": ident})
        for k, v in props.items():
            if v is not None and (k not in cur or cur[k] in (None, "", [])):
                cur[k] = v
        if also:
            self.extra_labels.setdefault(key, set()).update(also)

    def edge(self, src: tuple[str, str], rel: str, dst: tuple[str, str], *, source: str,
             asserted_by: str | None = None, **props) -> None:
        key = (src[0], src[1], rel, dst[0], dst[1])
        cur = self.edges.get(key)
        clean = {k: v for k, v in props.items() if v is not None}
        if cur is None:
            cur = self.edges[key] = {"source": source, **clean}
            if asserted_by:
                cur["asserted_by"] = [asserted_by]
        else:
            if asserted_by and asserted_by not in cur.setdefault("asserted_by", []):
                cur["asserted_by"].append(asserted_by)
            for k, v in clean.items():
                cur.setdefault(k, v)

    def has(self, label: str, ident: str) -> bool:
        return (label, ident) in self.nodes

    def write(self, out: Path) -> None:
        out.mkdir(parents=True, exist_ok=True)
        with (out / "nodes.jsonl").open("w") as f:
            for (label, ident), props in sorted(self.nodes.items()):
                labels = [label, *sorted(self.extra_labels.get((label, ident), ()))]
                f.write(json.dumps({"labels": labels, "props": props}, ensure_ascii=False, sort_keys=True) + "\n")
        with (out / "edges.jsonl").open("w") as f:
            for (sl, si, rel, dl, di), props in sorted(self.edges.items()):
                f.write(json.dumps({"src": [sl, si], "rel": rel, "dst": [dl, di], "props": props},
                                   ensure_ascii=False, sort_keys=True) + "\n")
