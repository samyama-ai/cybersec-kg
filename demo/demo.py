"""Narrated terminal demo: the cybersecurity knowledge graph on Samyama.

    python -m demo.demo --url http://127.0.0.1:8080             # paced, one step after another
    python -m demo.demo --url http://127.0.0.1:8080 --long      # long form: one tall report, for the GIF
    python -m demo.demo --url http://127.0.0.1:8080 --slides    # one query per screen
    python -m demo.demo --url http://127.0.0.1:8080 --no-pause  # no pacing, for a log or a test
    python -m demo.demo --write-cypher                          # write the ten queries to demo/queries.cypher

One bug, followed from the public record into one enterprise: Log4Shell
(CVE-2021-44228). First what the registries say about it (its scores and
weaknesses, the products it affects, what attackers do with it, what counters
and detects that). Then where it runs in the synthetic enterprise, the route
from the internet to the crown jewel that runs it, and what fixing it costs.

EVERY NUMBER HERE IS READ FROM THE GRAPH AT RUN TIME. Nothing is typed in, so
the demo cannot claim something the graph no longer contains. Each step is
labelled with the layer its answer rests on: the public registries are real,
the enterprise (OpenSecOps-Twin) is synthetic and describes no real
organisation.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

CYPHER_PATH = Path(__file__).resolve().parent / "queries.cypher"
DEFAULT_URL = os.environ.get("CYBERSEC_KG_URL", "http://127.0.0.1:8080")
WIDTH = 120
# In slide mode a query is shown in at most this many lines; the full text is in demo/queries.cypher.
SLIDE_CYPHER_LINES = 4

LAYER_STYLE = {
    "real": ("REAL", "green", "public registries"),
    "synthetic": ("SYNTHETIC", "yellow", "the synthetic enterprise; no real organisation"),
    "both": ("REAL BUG, SYNTHETIC ESTATE", "cyan", "public records matched to the synthetic enterprise"),
}
LONG_TAG = {
    "real": "[green]real data[/green]",
    "synthetic": "[yellow]synthetic enterprise[/yellow]",
    "both": "[cyan]real bug on the synthetic enterprise[/cyan]",
}

# (title, layer, what to say before it, rows to show, query)
STORY = [
    ("Thirteen public registries, each with its licence", "real",
     "First, what is this graph made of? (The synthetic enterprise is the fourteenth source.)", 13,
     "MATCH (s:Source) WHERE NOT s.id IN ['opensecops-twin', 'research-kit-linker']\n"
     "RETURN s.name AS source, s.license AS licence\n"
     "ORDER BY source"),
    ("Log4Shell in the public record", "real",
     "One bug: its severity, how likely it is to be exploited, and the weaknesses behind it.", 4,
     "MATCH (c:CVE {id: 'CVE-2021-44228'})-[:HAS_WEAKNESS]->(w:CWE)\n"
     "RETURN c.id AS cve, c.cvss_v31_score AS cvss, c.epss_score AS epss,\n"
     "       c.kev_date_added AS in_kev_since, w.id AS weakness, w.name AS weakness_name\n"
     "ORDER BY weakness"),
    ("The vendors whose products it affects", "real",
     "NVD lists every product it affects, and who makes each one.", 8,
     "MATCH (:CVE {id: 'CVE-2021-44228'})-[:AFFECTS_PRODUCT]->(p:Product)-[:MADE_BY]->(v:Vendor)\n"
     "RETURN v.name AS vendor, count(p) AS products\n"
     "ORDER BY products DESC, vendor LIMIT 8"),
    ("What an attacker does with it", "real",
     "CTID's analysts map it to ATT&CK techniques, each with its role and tactic.", 5,
     "MATCH (:CVE {id: 'CVE-2021-44228'})-[m:MAPS_TO_TECHNIQUE]->(t:Technique)-[:IN_TACTIC]->(ta:Tactic)\n"
     "WHERE m.source = 'ctid-mappings'\n"
     "RETURN t.id AS technique, t.name AS name, m.mapping_types AS role, ta.name AS tactic\n"
     "ORDER BY technique, tactic"),
    ("What counters the way in", "real",
     "The way in is Exploit Public-Facing Application (T1190): the D3FEND defences against it,\n"
     "and how many NIST SP 800-53 controls implement each.", 8,
     "MATCH (:Technique {id: 'T1190'})<-[:COUNTERS]-(d:DefensiveTechnique)\n"
     "OPTIONAL MATCH (d)<-[:IMPLEMENTED_BY]-(sc:SecurityControl)\n"
     "RETURN d.name AS d3fend_defence, count(sc) AS nist_controls\n"
     "ORDER BY nist_controls DESC, d3fend_defence LIMIT 8"),
    ("What detects it", "real",
     "The Sigma rules written for this CVE.", 4,
     "MATCH (r:DetectionRule)-[:DETECTS_VULN]->(:CVE {id: 'CVE-2021-44228'})\n"
     "RETURN r.title AS sigma_rule, r.level AS level\n"
     "ORDER BY sigma_rule"),
    ("Where it runs in the enterprise", "both",
     "Now the synthetic enterprise: the installed components that carry it, and the systems that run them.", 6,
     "MATCH (:CVE {id: 'CVE-2021-44228'})<-[:ALIASES]-(:Advisory)<-[:VULNERABLE_TO]-(s:SBOMComponent)\n"
     "      <-[:RUNS]-(a:Asset)-[:IN_ZONE]->(z:SecurityZone)\n"
     "RETURN a.id AS asset, z.name AS zone, a.is_crown_jewel AS crown_jewel,\n"
     "       s.name AS component, s.version AS version\n"
     "ORDER BY asset"),
    ("The route from the internet to the crown jewel", "synthetic",
     "One of them is a crown-jewel database. Three network flows lead to it from the internet.", 2,
     "MATCH (i:Asset {id: 'internet'})-[:OPENS]->(f1:NetworkFlow)-[:REACHES]->(a1:Asset {id: 'dmz-045'})\n"
     "      -[:OPENS]->(f2:NetworkFlow)-[:REACHES]->(a2:Asset {id: 'k8sprod-054'})\n"
     "      -[:OPENS]->(f3:NetworkFlow)-[:REACHES]->(cj:Asset {id: 'datacrownjewels-001'})\n"
     "RETURN i.id AS start, f1.port AS port_1, a1.id AS hop_1, f2.port AS port_2, a2.id AS hop_2,\n"
     "       f3.port AS port_3, cj.id AS crown_jewel"),
    ("What removes it, and what each fix costs", "synthetic",
     "Each upgrade that removes Log4Shell, the system it applies to, and its hours of work.", 6,
     "MATCH (ra:RemediationAction)-[:REMEDIATES]->(:Advisory)-[:ALIASES]->(:CVE {id: 'CVE-2021-44228'})\n"
     "MATCH (ra)-[:APPLIES_TO]->(s:SBOMComponent)<-[:RUNS]-(a:Asset)\n"
     "RETURN ra.id AS upgrade, a.id AS asset, s.name AS component, ra.cost_hours AS hours\n"
     "ORDER BY hours, upgrade"),
    ("The cheapest upgrades that take exploited bugs off the crown jewels", "both",
     "Beyond Log4Shell: every upgrade that removes an actively exploited (CISA KEV) bug from a crown jewel.", 8,
     "MATCH (a:Asset {is_crown_jewel: true})-[:RUNS]->(s:SBOMComponent)<-[:APPLIES_TO]-(ra:RemediationAction)\n"
     "      -[:REMEDIATES]->(:Advisory)-[:ALIASES]->(c:CVE {in_kev: true})\n"
     "RETURN a.id AS crown_jewel, ra.id AS upgrade, count(DISTINCT c) AS exploited_cves_removed,\n"
     "       ra.cost_hours AS hours\n"
     "ORDER BY hours, exploited_cves_removed DESC, crown_jewel LIMIT 8"),
]

SOURCES_LINE = ("data: NVD · CISA KEV · FIRST EPSS · MITRE CWE, CAPEC, ATT&CK, D3FEND "
                "· SigmaHQ · NIST SP 800-53, CSF 2.0 · CTID · OSV · OpenAlex")
TAKEAWAY = ("One bug, from the public record to the systems that run it and the cheapest fix —\n"
            "every step a graph traversal over public registries joined to one enterprise.")
CLOSING = ("Real data: the public registries (NVD, CISA KEV, FIRST EPSS, MITRE, SigmaHQ, NIST, CTID, OSV).\n"
           "The enterprise (assets, zones, network flows, installed components, upgrades) is synthetic\n"
           "and describes no real organisation.")


class Engine:
    """The engine's HTTP query endpoint, returning the column names with the rows."""

    def __init__(self, url: str, graph: str):
        self.url, self.graph = url.rstrip("/") + "/api/query", graph

    def query(self, statement: str) -> tuple[list[str], list[list]]:
        body = json.dumps({"query": statement, "graph": self.graph}).encode()
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=300) as r:
            d = json.loads(r.read())
        if d.get("error"):
            raise RuntimeError(f"{d['error']}\n{statement}")
        return d.get("columns") or [], d.get("records") or []


def cell(value, column: str = "") -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        return ", ".join(cell(v) for v in value)
    if isinstance(value, float):
        return f"{value:.1f}" if value.is_integer() else f"{value:g}"
    if isinstance(value, int):
        # a port or a year shown as "5,432" or "2,021" reads as a fault
        return str(value) if column.startswith("port") or column.endswith("year") else f"{value:,}"
    return str(value)


def pause(seconds: float, paced: bool) -> None:
    """DEMO_PACE tunes the cadence of a recording without an edit."""
    if paced:
        time.sleep(seconds * float(os.environ.get("DEMO_PACE", "1.0")))


def count(engine: Engine, pattern: str) -> int:
    return engine.query(f"MATCH {pattern} RETURN count(*)")[1][0][0]


def timed(engine: Engine, statement: str) -> tuple[list[str], list[list], float]:
    began = time.perf_counter()
    columns, rows = engine.query(statement)
    return columns, rows, 1000 * (time.perf_counter() - began)


def table(columns: list[str], rows: list[list], limit: int) -> Table:
    t = Table(show_edge=False, pad_edge=False, box=None, header_style="bold magenta")
    for column, sample in zip(columns, (rows or [[]])[0], strict=False):
        numeric = isinstance(sample, (int, float)) and not isinstance(sample, bool)
        t.add_column(column, justify="right" if numeric else "left")
    for row in rows[:limit]:
        t.add_row(*(escape(cell(v, c)) for v, c in zip(row, columns, strict=True)))
    return t


def title_card(console: Console, engine: Engine) -> None:
    cves = count(engine, "(n:CVE)")
    kev = count(engine, "(n:CVE {in_kev: true})")
    techniques = count(engine, "(n:Technique)")
    assets = count(engine, "(n:Asset)")
    console.print(Panel.fit(
        "[bold]Samyama · Cybersecurity Knowledge Graph[/bold]\n"
        f"{cves:,} CVEs ({kev:,} actively exploited) · {techniques:,} ATT&CK techniques · "
        f"{assets:,} systems of a synthetic enterprise\n"
        f"[dim]{SOURCES_LINE}[/dim]",
        border_style="cyan"))


def run_long(console: Console, engine: Engine, paced: bool) -> list[int]:
    """Long form: one tall report, in the layout of the other Samyama KG demos."""
    title_card(console, engine)
    pause(1.4, paced)
    nodes = count(engine, "(n)")
    edges = count(engine, "()-[r]->()")
    console.print()
    console.rule("[bold cyan]1 · Graph loaded into Samyama")
    pause(0.5, paced)
    console.print(f"  [green]loaded[/green] [bold]{nodes:,}[/bold] nodes · [bold]{edges:,}[/bold] edges")
    pause(1.3, paced)

    empty = []
    for step, (title, layer, lead, limit, statement) in enumerate(STORY, start=1):
        console.print()
        console.rule(f"[bold cyan]{step + 1} · {title}")
        pause(0.5, paced)
        console.print(f"  [dim]Q{step}.[/dim] [bold white]{title}[/bold white]  [dim]·[/dim] {LONG_TAG[layer]}")
        console.print(f"       [italic dim]{escape(' '.join(lead.split()))}[/italic dim]")
        console.print(f"  [dim]cypher>[/dim] [yellow]{escape(' '.join(statement.split()))}[/yellow]")
        columns, rows, took = timed(engine, statement)
        console.print(table(columns, rows, limit))
        console.print(f"  [green]→[/green] {len(rows)} row(s) in [bold]{took:.1f} ms[/bold]")
        pause(3.2, paced)
        if not rows:
            empty.append(step)

    console.print()
    console.print(Panel.fit(f"[bold green]{TAKEAWAY}[/bold green]", border_style="green"))
    console.print("  [dim]The enterprise is synthetic and describes no real organisation. "
                  "The registries are public.[/dim]")
    pause(1.6, paced)
    return empty


def shown_cypher(statement: str, slides: bool) -> str:
    lines = statement.splitlines()
    if not slides or len(lines) <= SLIDE_CYPHER_LINES:
        return statement
    return "\n".join(lines[:SLIDE_CYPHER_LINES - 1] + ["…"])


def run_steps(console: Console, engine: Engine, paced: bool, slides: bool) -> list[int]:
    """One step after another, each with its question, its query, and the answer."""
    title_card(console, engine)
    pause(2.0, paced)
    empty = []
    for step, (title, layer, lead, limit, statement) in enumerate(STORY, start=1):
        tag, colour, meaning = LAYER_STYLE[layer]
        if slides:
            console.clear()
        console.rule(f"[bold]{step}/{len(STORY)}  {title}[/bold]")
        console.print(lead)
        console.print(f"[{colour}]\\[{tag}][/{colour}] [dim]{meaning}[/dim]\n")
        console.print(shown_cypher(statement, slides) + "\n", style="dim", highlight=False, markup=False)
        pause(1.5, paced)
        columns, rows, took = timed(engine, statement)
        console.print(table(columns, rows, limit))
        more = len(rows) - limit
        note = f"  and {more} more" if more > 0 else ""
        console.print(f"[dim]{len(rows)} rows in {took:.0f} ms{note}[/dim]\n")
        pause(4.0, paced)
        if not rows:
            empty.append(step)
    if slides:
        console.clear()
    console.print(Panel.fit(CLOSING, title="What you just saw", border_style="cyan"))
    pause(5.0, paced)
    return empty


def write_cypher(path: Path = CYPHER_PATH) -> Path:
    """The ten queries in full, in the order the demo runs them."""
    lines = ["// The ten queries of the demo, in the order it runs them.",
             "// Written by `python -m demo.demo --write-cypher`. Do not edit.", ""]
    for step, (title, layer, lead, _limit, statement) in enumerate(STORY, start=1):
        lines += [f"// {step}. {title}  (layer: {layer})"]
        lines += [f"// {line}" for line in lead.splitlines()]
        lines += [statement + ";", ""]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m demo.demo", description=__doc__.splitlines()[0])
    ap.add_argument("--url", default=DEFAULT_URL, help="engine URL (default: $CYBERSEC_KG_URL or %(default)s)")
    ap.add_argument("--graph", default="default", help="graph or tenant holding the KG (default: %(default)s)")
    ap.add_argument("--long", action="store_true", help="long form: one tall report, for the GIF")
    ap.add_argument("--slides", action="store_true", help="one query per screen")
    ap.add_argument("--no-pause", action="store_true", help="do not pace the output")
    ap.add_argument("--write-cypher", action="store_true", help="write the queries to demo/queries.cypher and exit")
    args = ap.parse_args(argv)
    if args.write_cypher:
        print(f"wrote {write_cypher()}")
        return 0

    console = Console(width=WIDTH)
    engine = Engine(args.url, args.graph)
    try:
        empty = (run_long(console, engine, not args.no_pause) if args.long
                 else run_steps(console, engine, not args.no_pause, args.slides))
    except (urllib.error.URLError, OSError) as exc:
        console.print(f"[red]cannot reach the engine at {args.url}: {exc}[/red]\n"
                      "[dim]Load the graph first (README, 'Load it without building it').[/dim]")
        return 1
    if empty:
        console.print(f"[red]these steps returned no rows: {', '.join(map(str, empty))}[/red]")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
