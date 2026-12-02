"""Every file the build reads under raw/ is one etl.download_data fetches.

A clean checkout has only what download_data writes, so a file the build reads but SOURCES does not
list is silently missing there (the CSF catalog was, once: zero CSF nodes and only a warning). The
list of files read is taken from the code, two ways:

- by running etl.build.build on an empty raw/ with every reader replaced by a recorder, and noting
  each path under raw/ that build() passes to a reader or tests with exists(), is_dir() or glob();
- by collecting every file name the readers (etl/sources/*.py) and etl/build.py spell out, which
  covers the files a reader opens inside a folder it is handed (nist-oscal, nist-cprt).
"""
from __future__ import annotations

import ast
import json
import re
from fnmatch import fnmatch
from pathlib import Path

import pytest

import etl.build as build_mod
from etl.download_data import SOURCES

ROOT = Path(__file__).resolve().parents[1]
FILE_NAME = re.compile(r"[\w*][\w.*-]*\.(?:json|zip|xml|gz|xlsx|csv)")
# file names in the code that are not source files: what download_data writes beside them, and output
# not downloaded: the manifest and summary are written by the pipeline itself, and the research layer is
# read from data/research/ in this repository (meta.json), exported from a research-kit run (works.json)
NOT_SOURCE_FILES = {"manifest.json", "summary.json", "meta.json", "works.json"}

# every reader etl.build calls, as (module, function); a new one must be added here, or the
# recording build below fails on it reading an empty raw/
READERS = [("mitre", "load_cwe"), ("mitre", "load_capec"), ("mitre", "load_attack"), ("nvd", "load_nvd"),
           ("exploitability", "load_kev"), ("exploitability", "load_epss"), ("nist", "load_nist"),
           ("csf", "load_csf"), ("osv", "load_osv"), ("sigma", "load_sigma"), ("d3fend", "load_d3fend"),
           ("ctid", "load_ctid")]


def fetched(sid: str, pattern: str) -> bool:
    """Whether download_data writes a file `pattern` (a name or a glob) names under raw/<sid>/."""
    return any(fnmatch(name, pattern) for _, name in SOURCES.get(sid, []))


def recorded_reads(raw: Path, monkeypatch) -> set[str]:
    """Paths relative to raw/ that build() reads or looks for; a folder handed to a reader ends in '/'."""
    seen: set[str] = set()

    def under(p) -> str | None:
        try:
            return Path(p).relative_to(raw).as_posix()
        except ValueError:
            return None

    def note(arg):
        for p in arg if isinstance(arg, (list, tuple)) else [arg]:
            rel = under(p) if isinstance(p, Path) else None
            if rel and rel != "manifest.json":
                seen.add(rel + "/" if "." not in Path(rel).name and "*" not in rel else rel)

    def recorder(*args, **kwargs):
        for a in (*args, *kwargs.values()):
            note(a)
        return {}

    for mod, fn in READERS:
        monkeypatch.setattr(getattr(build_mod, mod), fn, recorder)
    monkeypatch.setattr(build_mod.twin, "build_twin", lambda g: {"seed": 1})
    monkeypatch.delenv("CYBERSEC_SKIP_NVD", raising=False)

    real = {m: getattr(Path, m) for m in ("exists", "is_dir", "glob")}

    def exists(self, *a, **k):
        if under(self) is None or under(self) == "manifest.json":
            return real["exists"](self, *a, **k)
        note(self)
        return True                              # take every optional branch

    def is_dir(self, *a, **k):
        if under(self) is None:
            return real["is_dir"](self, *a, **k)
        return True

    def glob(self, pattern, *a, **k):
        if under(self) is None:
            return real["glob"](self, pattern, *a, **k)
        return iter([self / pattern])            # the glob itself stands for the files it matches

    monkeypatch.setattr(Path, "exists", exists)
    monkeypatch.setattr(Path, "is_dir", is_dir)
    monkeypatch.setattr(Path, "glob", glob)
    build_mod.build(raw)
    return seen


@pytest.fixture
def raw(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "manifest.json").write_text(json.dumps({}))
    return raw


def test_every_path_the_build_reads_is_downloaded(raw, monkeypatch):
    reads = recorded_reads(raw, monkeypatch)
    # the recorder sees the files build() names, including the CSF catalog it checks for
    assert "nist-oscal/NIST_CSF_v2.0_catalog.json" in reads and "mitre-cwe/cwec_latest.xml.zip" in reads
    missing = []
    for rel in sorted(reads):
        sid, _, name = rel.partition("/")
        if sid not in SOURCES or (name and not fetched(sid, name)):
            missing.append(rel)
    assert not missing, f"etl.build reads these under raw/, but etl.download_data.SOURCES does not fetch them: {missing}"


def _names_in(path: Path) -> set[str]:
    """File names spelt out in a module: string constants, and f-strings with each {...} read as '*'."""
    out = set()
    for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(n, ast.JoinedStr):
            text = "".join(v.value if isinstance(v, ast.Constant) else "*" for v in n.values)
        elif isinstance(n, ast.Constant) and isinstance(n.value, str):
            text = n.value
        else:
            continue
        if FILE_NAME.fullmatch(text):
            out.add(text)
    return out


def test_every_file_name_in_the_readers_is_downloaded():
    names = {}
    for path in [ROOT / "etl" / "build.py", *sorted((ROOT / "etl" / "sources").glob("*.py"))]:
        for name in _names_in(path) - NOT_SOURCE_FILES:
            names.setdefault(name, path.name)
    # the scan finds the names the readers open inside the folders they are handed
    assert {"NIST_CSF_v2.0_catalog.json", "csf-2.0-informative-references.xlsx", "NIST_SP-800-53_rev5_catalog.json",
            "NIST_SP-800-53_rev5_*-baseline-resolved-profile_catalog.json"} <= set(names)
    missing = sorted(f"{name} ({where})" for name, where in names.items() if not any(fetched(s, name) for s in SOURCES))
    assert not missing, f"named in the readers, but not fetched by etl.download_data.SOURCES: {missing}"
