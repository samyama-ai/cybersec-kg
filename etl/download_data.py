"""Fetch step: download each registry file into raw/ and record what was read.

    python -m etl.download_data                 # every source
    python -m etl.download_data mitre-cwe cisa-kev

For every file it writes raw/<source>/<file> and adds an entry to
raw/manifest.json: source id, URL, retrieval time (UTC), byte size and
SHA-256. The ETL step reads only raw/ and the manifest, never the network, so
a build is reproducible from the manifest. raw/ is not committed (.gitignore).

Source ids match the Source Registry table in PROVENANCE.md.
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from etl.sources.ctid import ATTACK_VERSION, file_stem

RAW = Path(__file__).resolve().parents[1] / "raw"
USER_AGENT = "cybersec-kg-fetch/0.1 (+https://github.com/samyama-ai/cybersec-kg)"

# Every GitHub source is read at a fixed commit, not a branch, so a fetch today gets the bytes the
# published build read. Each is the branch head when the manifest's file was fetched; the commit was
# found with the GitHub REST API (`commits?sha=<branch>&until=<retrieved_at>`) and checked by fetching
# the file from it again: every raw.githubusercontent.com file has the manifest's SHA-256. The Sigma
# archive at that commit holds the same 5,603 files (same sizes and CRCs), but its zip has another
# SHA-256, because GitHub names the top folder after the ref (sigma-<commit>/, not sigma-master/);
# etl.sources.sigma does not read that folder name. To move a source on, change its commit here.
ATTACK_STIX = ("mitre-attack/attack-stix-data", "a8db2f52eb933c9c99060c123e088b3326d3a607")   # 2026-11-05
OSCAL = ("usnistgov/oscal-content", "f0de6d8d8c059d374f15e0ae07508d82e370fc1d")              # 2026-10-22
CTID = ("center-for-threat-informed-defense/mappings-explorer",
        "69c2e8e00661c965a757d59428b7cf2de5a74523")                                       # 2026-11-18
SIGMA = ("SigmaHQ/sigma", "088855f00b65a19e345b09c1619272b44f92fea4")                       # 2026-11-17


def github_raw(pin: tuple[str, str], path: str) -> str:
    repo, commit = pin
    return f"https://raw.githubusercontent.com/{repo}/{commit}/{path}"


def _ctid(framework: str, domain: str) -> tuple[str, str]:
    """A Mappings Explorer file: (pinned URL, local name), e.g. kev-07.28.2025_attack-16.1-enterprise.json."""
    stem = file_stem(framework)
    name = f"{stem}_attack-{ATTACK_VERSION}-{domain}.json"
    path = f"mappings/{framework}/attack-{ATTACK_VERSION}/{stem}/{domain}/{name}"
    return github_raw(CTID, path), name


SP800_53 = "nist.gov/SP800-53/rev5/json"
# The other sources are not on GitHub and are read from live or "latest" URLs with no commit to pin
# (MITRE CWE and CAPEC "latest", CISA KEV, FIRST EPSS "current", the NVD yearly feeds, D3FEND, OSV):
# for them the manifest's SHA-256 is the only record of the bytes a build read; a later fetch may differ.

# source id -> list of (url, local file name)
SOURCES: dict[str, list[tuple[str, str]]] = {
    "mitre-cwe": [("https://cwe.mitre.org/data/xml/cwec_latest.xml.zip", "cwec_latest.xml.zip")],
    "mitre-capec": [("https://capec.mitre.org/data/xml/capec_latest.xml", "capec_latest.xml")],
    "mitre-attack": [(github_raw(ATTACK_STIX, f"{d}/{d}.json"), f"{d}.json")
                     for d in ("enterprise-attack", "mobile-attack", "ics-attack")],
    "cisa-kev": [("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                  "known_exploited_vulnerabilities.json")],
    "first-epss": [("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", "epss_scores-current.csv.gz")],
    # NVD JSON 2.0 yearly feeds: every CVE, grouped by the year in its id
    "nvd": [(f"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{y}.json.gz", f"nvdcve-2.0-{y}.json.gz")
            for y in range(2002, datetime.now(timezone.utc).year + 1)],
    "mitre-d3fend": [("https://d3fend.mitre.org/ontologies/d3fend.json", "d3fend.json"),
                     ("https://d3fend.mitre.org/api/version.json", "version.json")],
    # the local name stays sigma-master.zip, the name etl.build reads
    "sigmahq": [(f"https://github.com/{SIGMA[0]}/archive/{SIGMA[1]}.zip", "sigma-master.zip")],
    "nist-oscal": [*((github_raw(OSCAL, f"{SP800_53}/{f}"), f)
                     for f in ("NIST_SP-800-53_rev5_catalog.json",
                               *(f"NIST_SP-800-53_rev5_{b}-baseline-resolved-profile_catalog.json"
                                 for b in ("LOW", "MODERATE", "HIGH")))),
                   # NIST CSF 2.0 as an OSCAL catalog, from the same repository at the same commit; the
                   # file there has the SHA-256 the manifest records for the 2026-11-26 fetch (0ac12904...)
                   (github_raw(OSCAL, "nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json"), "NIST_CSF_v2.0_catalog.json")],
    # Center for Threat-Informed Defense, Mappings Explorer (Apache-2.0): hand-made KEV -> ATT&CK and
    # NIST SP 800-53 Rev 5 -> ATT&CK mappings. Their versions are named once, in etl.sources.ctid,
    # which also refuses a file written for another version.
    "ctid-mappings": [_ctid("kev", "enterprise"), _ctid("kev", "mobile"), _ctid("nist_800_53", "enterprise")],
    # OSV: one zip of every advisory per ecosystem
    "osv": [(f"https://osv-vulnerabilities.storage.googleapis.com/{e}/all.zip", f"{e}.zip")
            for e in ("PyPI", "crates.io", "npm", "Maven", "Go")],
    # NIST CSF 2.0 Reference Tool export: the CSF 2.0 core with its informative
    # references, including SP 800-53 Rev 5 (US government work). NIST labels this
    # export user-generated from the tool, not an official publication. The CSF tree
    # itself comes from the OSCAL catalog (nist-oscal, above).
    # - Format: despite `/json/` in its path, the endpoint answers with an .xlsx
    #   (Content-Disposition: csf2.xlsx), which is what etl/sources/csf.py reads;
    #   expect_format() refuses anything that is not a zip.
    # - No pin: it is a live service of the tool with no commit or release to name, and
    #   it does not return the same bytes twice (a refetch on 2026-12-01 was 1 byte
    #   shorter, with another SHA-256). The manifest's SHA-256 records what a build read.
    "nist-cprt": [("https://csrc.nist.gov/extensions/nudp/services/json/csf/download?olirids=all",
                   "csf-2.0-informative-references.xlsx")],
}

# What each kind of file starts with. An endpoint that answers with an error page or
# another format is refused before the file replaces the last good copy.
MAGIC = {".zip": (b"PK\x03\x04",), ".xlsx": (b"PK\x03\x04",), ".gz": (b"\x1f\x8b",),
         ".json": (b"{", b"["), ".xml": (b"<",)}


def expect_format(path: Path, name: str) -> None:
    """Raise ValueError unless the file at `path` starts the way a file called `name` should."""
    starts = MAGIC.get(Path(name).suffix.lower())
    if starts is None:
        return
    with path.open("rb") as f:
        head = f.read(64).lstrip(b"\xef\xbb\xbf \t\r\n")
    if not head.startswith(starts):
        raise ValueError(f"{name}: the response is not a {Path(name).suffix} file (it starts {head[:16]!r})")


def download(url: str, dest: Path, tries: int = 3) -> tuple[int, str]:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    for attempt in range(1, tries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            h = hashlib.sha256()
            size = 0
            with urllib.request.urlopen(req, timeout=300) as r, tmp.open("wb") as f:
                while chunk := r.read(1 << 20):
                    f.write(chunk)
                    h.update(chunk)
                    size += len(chunk)
            expect_format(tmp, dest.name)
            tmp.replace(dest)
            return size, h.hexdigest()
        except ValueError as e:  # a wrong format: not retried
            tmp.unlink(missing_ok=True)
            raise RuntimeError(f"{url}: {e}") from e
        except Exception as e:  # network errors: retry, then report
            if attempt == tries:
                raise RuntimeError(f"{url}: {e}") from e
            time.sleep(5 * attempt)
    raise AssertionError("unreachable")


def main(argv: list[str]) -> int:
    wanted = argv or list(SOURCES)
    unknown = [s for s in wanted if s not in SOURCES]
    if unknown:
        print(f"unknown source(s): {unknown}; known: {list(SOURCES)}", file=sys.stderr)
        return 2
    manifest_path = RAW / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    failed = 0
    for source in wanted:
        for url, name in SOURCES[source]:
            dest = RAW / source / name
            try:
                size, sha = download(url, dest)
            except RuntimeError as e:
                print(f"FAILED {source}: {e}", file=sys.stderr)
                failed += 1
                continue
            manifest.setdefault(source, {})[name] = {
                "url": url, "retrieved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "bytes": size, "sha256": sha}
            print(f"{source}/{name}: {size:,} bytes sha256 {sha[:16]}…")
    RAW.mkdir(exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
