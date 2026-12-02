"""The `meta` block a result file starts with: what produced it, from which commit, on what, and when.

    {"meta": {"tool": "benchmarks.nlq", "run_date": "2026-12-01", "git_commit": "c2fda90...", "git_dirty": false,
              "engine": {"version": "1.15.0", "nodes": 1214925, "edges": 2953571}, "build": "...", ...}}

`engine` is what the engine's `GET /api/status` reports at the start of the run
(its version and the node and edge counts it holds), or None for a result
read from the build files. A value that could not be found is None, never a
guess; a file written before this block existed carries what is known and
says what is not in `unknown`.
"""
from __future__ import annotations

import datetime
import json
import subprocess
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def git_state(root: Path = ROOT) -> tuple[str | None, bool | None]:
    """(HEAD commit, whether tracked files differ from it); (None, None) outside a git checkout."""
    try:
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, timeout=10)
        if head.returncode:
            return None, None
        dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=root,
                               capture_output=True, text=True, timeout=30)
        return head.stdout.strip(), (bool(dirty.stdout.strip()) if dirty.returncode == 0 else None)
    except (OSError, subprocess.SubprocessError):
        return None, None


def engine_status(url: str, timeout: float = 10) -> dict:
    """The engine's version and counts from `GET /api/status`; each None if it does not say."""
    try:
        with urllib.request.urlopen(url.rstrip("/") + "/api/status", timeout=timeout) as r:
            s = json.loads(r.read())
    except (OSError, ValueError):
        s = {}
    s = s if isinstance(s, dict) else {}
    storage = s.get("storage") if isinstance(s.get("storage"), dict) else {}
    return {"version": s.get("version"), "nodes": storage.get("nodes"), "edges": storage.get("edges")}


def meta(tool: str, engine_url: str | None = None, build=None, **extra) -> dict:
    """The block for a run starting now. `build` names what was loaded (a snapshot, a build directory)."""
    commit, dirty = git_state()
    return {"tool": tool, "run_date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
            "git_commit": commit, "git_dirty": dirty,
            "engine": engine_status(engine_url) if engine_url else None, "build": build, **extra}
