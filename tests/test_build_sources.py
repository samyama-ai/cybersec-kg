import json

from etl.build import LICENSES, source_versions, unread_sources, version_of


def test_every_source_read_gets_a_source_node():
    meta = {sid: {} for sid in LICENSES if sid != "nist-cprt"}
    meta["nist-csf"] = {"tree": {}, "references": {"control_references": 1}}
    assert unread_sources(meta) == set()


def test_skipped_sources_get_no_source_node():
    meta = {sid: {} for sid in LICENSES if sid not in ("nvd", "ctid-mappings", "nist-cprt")}
    assert unread_sources(meta) == {"nvd", "ctid-mappings", "nist-cprt"}
    # the CSF tree without the Reference Tool export: nist-cprt was not read
    meta["nist-csf"] = {"tree": {}}
    assert unread_sources(meta) == {"nvd", "ctid-mappings", "nist-cprt"}


# the shapes the readers report on the current inputs (values shortened)
META = {
    "mitre-cwe": {"version": "5.0", "date": "2026-09-09", "weaknesses": 969},
    "mitre-capec": {"version": "3.9", "patterns": 615},
    "mitre-attack": {"enterprise-attack": "20.1", "mobile-attack": "20.1", "ics-attack": "20.1", "objects": 3},
    "nvd": {"files": 25, "cves": 427567},
    "cisa-kev": {"version": "2026.11.17", "count": 1782},
    "first-epss": {"version": "v2026.06.15", "scores": 300000},
    "nist-oscal": {"version": "5.2.0", "controls": 1196},
    "nist-csf": {"version": "2.0", "subcategories": 185, "references": {"subcategory_rows": 185,
                                                                      "control_references": 1158}},
    "osv": {"advisories": 200000},
    "opensecops-twin": {"seed": 20261116, "assets": 500},
    "sigmahq": {"rules": 3100},
    "mitre-d3fend": {"version": "1.6.0", "techniques": 497},
    "ctid-mappings": {"files": {"kev.json": {"framework": "kev", "framework_version": "07.28.2025",
                                            "attack_version": "16.1"}}},
    "research-kit-linker": {"run": "cybersec", "linker_commit": "745f51b", "papers": 417, "links": 506},
}
MANIFEST = {sid: {"f": {"retrieved_at": "2026-11-26T03:59:11+00:00", "sha256": "0", "url": "u"}} for sid in LICENSES}


def test_versions_match_the_previous_build_except_the_null():
    """On the current inputs the Source and Vocabulary versions are what the build wrote before
    source_versions existed (the expressions below), apart from nist-cprt's "null"."""
    versions = source_versions(META, MANIFEST)
    assert list(versions) == list(LICENSES)                     # every source read, in the same order
    for sid in LICENSES:
        report, short = versions[sid]
        if sid == "nist-cprt":
            # was json.dumps(meta.get("nist-cprt")) == "null"; now what its reader reported
            assert report == json.dumps(META["nist-csf"]["references"], sort_keys=True)
            assert short == "retrieved 2026-11-26"
            continue
        if sid == "openalex":
            # the research layer's two sources share the one report made when data/research/ was read
            assert report == json.dumps(META["research-kit-linker"], sort_keys=True)
            assert short == "research run cybersec, linker 745f51b"
            continue
        assert report == json.dumps(META.get(sid), sort_keys=True)       # the old Source.version
        assert short == version_of(sid, META, MANIFEST)                   # the old Vocabulary.version
    assert "null" not in {r for r, _ in versions.values()}


def test_a_source_not_read_claims_no_version():
    meta = {k: v for k, v in META.items() if k not in ("nvd", "ctid-mappings")}
    meta["nist-csf"] = {"version": "2.0"}                       # the CSF tree without the Reference Tool export
    versions = source_versions(meta, MANIFEST)
    # before, the nvd Vocabulary got "retrieved 2026-11-26" from the manifest although NVD was not read
    assert {"nvd", "ctid-mappings", "nist-cprt"}.isdisjoint(versions)
    assert all(r not in (None, "null") for r, _ in versions.values())
    assert versions["osv"][1] == "retrieved 2026-11-26"
