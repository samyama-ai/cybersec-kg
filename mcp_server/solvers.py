"""The exact solvers behind the MCP tools: unit-capacity min cut and 0/1 knapsack, plus the greedy baselines.

Pure functions over plain lists, no engine access; tools.py fetches the data and calls them.

An item (knapsack and greedy) is a dict with `id` (str), `cost` (whole hours, an int >= 0) and
`risk` (a number >= 0). Both solvers count an item's risk rounded to 9 decimal places (`value`)
and report totals rounded to 4, so the exact answer and the baselines are on one scale.
"""
from __future__ import annotations

import math
from collections import defaultdict, deque

MAX_BUDGET = 20000          # hours; the DP is O(items x budget) in time and bytes
MAX_ITEMS = 2000            # with MAX_BUDGET, at most 40 MB of choice table (the twin has 830 upgrades)
REL_TOL = 1e-12             # a gain counts only above this fraction of the value it would replace


class SolverInputError(ValueError):
    """Input the exact solvers refuse: too large, or not a cost or risk they can add up."""


def _better(new: float, old: float, tol: float = REL_TOL) -> bool:
    """`new` beats `old` by more than rounding: the margin scales with the values, so a tie at 4,000 is
    still a tie (1e-12 is about one float step there), and a real gain at 1e-6 still counts."""
    return new > old + tol * max(1.0, abs(old), abs(new))


def min_cut(edges: list[tuple[str, str, str]], source: str, sink: str) -> tuple[int, list[str]]:
    """Fewest flows whose closing disconnects sink from source; returns (size, flow ids).

    Each edge is a tuple `(from node, flow id, to node)`, the order `MATCH (s)-[:OPENS]->(f)-[:REACHES]->(d)
    RETURN s.id, f.id, d.id` gives. A flow is cut once, whatever it connects: it becomes an inner edge of
    capacity 1 (flow in -> flow out), and its sources and destinations join it with edges no cut can use.
    So a flow node with two sources or two destinations, which the query returns as several rows, still
    counts as one flow. Edmonds-Karp; parallel flows between the same pair are separate flows. Source and
    sink must differ: with source == sink every search "reaches" the sink without an edge.
    """
    if source == sink:
        raise SolverInputError("min_cut needs a source and a sink that differ")
    adj: dict[tuple, list[int]] = defaultdict(list)
    to, cap, fid = [], [], []
    wide = len(edges) + 1                  # more than any cut: these edges are never in one

    def add(u: tuple, v: tuple, c: int, f: str | None):
        adj[u].append(len(to)); to.append(v); cap.append(c); fid.append(f)
        adj[v].append(len(to)); to.append(u); cap.append(0); fid.append(None)

    flows = sorted({f for _, f, _ in edges})
    for f in flows:
        add(("in", f), ("out", f), 1, f)
    for s, f, d in sorted(set(edges)):
        add(("asset", s), ("in", f), wide, None)
        add(("out", f), ("asset", d), wide, None)
    src, dst = ("asset", source), ("asset", sink)
    flow = 0
    while True:
        prev: dict[tuple, int] = {src: -1}
        q = deque([src])
        while q and dst not in prev:
            u = q.popleft()
            for e in adj[u]:
                if cap[e] > 0 and to[e] not in prev:
                    prev[to[e]] = e
                    q.append(to[e])
        if dst not in prev:
            break
        v = dst
        while v != src:                    # every route crosses a capacity-1 flow edge: augment by 1
            e = prev[v]
            cap[e] -= 1
            cap[e ^ 1] += 1
            v = to[e ^ 1]
        flow += 1
    reach, q = {src}, deque([src])
    while q:
        u = q.popleft()
        for e in adj[u]:
            if cap[e] > 0 and to[e] not in reach:
                reach.add(to[e])
                q.append(to[e])
    # `is not None`: only a flow's inner edge has an id, and a flow id may be any string, even ""
    cut = sorted(fid[e] for u in reach for e in adj[u] if fid[e] is not None and to[e] not in reach)
    return flow, cut


def _whole(x, what: str) -> int:
    if isinstance(x, bool) or not isinstance(x, int) or x < 0:
        raise SolverInputError(f"{what} must be a whole number >= 0; got {x!r}")
    return x


def check_items(items: list[dict], budget: int) -> None:
    """Refuse what would make the solvers wrong or unbounded: a budget outside 0..MAX_BUDGET, more than
    MAX_ITEMS items, or a negative, fractional or non-numeric cost, or a risk that is not a finite number >= 0."""
    if _whole(budget, "budget") > MAX_BUDGET:
        raise SolverInputError(f"budget must be at most {MAX_BUDGET}; got {budget}")
    if len(items) > MAX_ITEMS:
        raise SolverInputError(f"{len(items)} items is more than the exact solver takes ({MAX_ITEMS}); "
                               "narrow the question (for example kev_only) or raise MAX_ITEMS")
    for it in items:
        _whole(it["cost"], f"cost of {it['id']}")
        r = it["risk"]
        if isinstance(r, bool) or not isinstance(r, (int, float)) or not (r >= 0 and math.isfinite(r)):
            raise SolverInputError(f"risk of {it['id']} must be a finite number >= 0; got {r!r}")


def value(item: dict) -> float:
    """The risk an item counts for, in both solvers."""
    return round(item["risk"], 9)


def knapsack(items: list[dict], budget: int) -> tuple[float, list[str], list[tuple[int, float]]]:
    """Exact 0/1 knapsack on integer hours: the most risk removable within `budget`, and the Pareto frontier.

    Returns (risk removed, chosen ids sorted, [(hours, best risk within those hours)] at each step up).
    """
    check_items(items, budget)
    best = [0.0] * (budget + 1)
    take = [bytearray(budget + 1) for _ in items]          # 1 byte per (item, hour), not a list of bools
    for k, it in enumerate(items):
        c, v = it["cost"], value(it)
        for b in range(budget, c - 1, -1):
            if _better(best[b - c] + v, best[b]):
                best[b] = best[b - c] + v
                take[k][b] = 1
    chosen, b = [], budget
    for k in range(len(items) - 1, -1, -1):
        if take[k][b]:
            chosen.append(items[k]["id"])
            b -= items[k]["cost"]
    frontier, last = [], -1.0
    for h in range(budget + 1):
        if _better(best[h], last, 1e-9):
            frontier.append((h, round(best[h], 4)))
            last = best[h]
    return round(best[budget], 4), sorted(chosen), frontier


def by_risk_per_hour(i: dict) -> tuple:
    """Sort key: most risk per hour first; a zero-cost action (nothing to spend) goes first, not a ZeroDivisionError."""
    return (-(i["risk"] / i["cost"]) if i["cost"] else float("-inf"), i["id"])


def greedy(items: list[dict], budget: int, key) -> float:
    """The baseline: take items in `key` order (sorted ascending), each one that still fits the hours left,
    and return the risk removed. Not optimal; the tools report it beside the exact knapsack."""
    check_items(items, budget)
    left, got = budget, 0.0
    for it in sorted(items, key=key):
        if it["cost"] <= left:
            left -= it["cost"]
            got += value(it)
    return round(got, 4)

