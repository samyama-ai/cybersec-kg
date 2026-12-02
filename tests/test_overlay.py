import json

from etl.lockfiles import from_purl, read_cargo_lock, read_cyclonedx, read_package_lock, read_spdx, read_uv_lock
from etl.overlay import match

LOCK_V3 = {"name": "app", "lockfileVersion": 3, "packages": {
    "": {"dependencies": {"express": "^4"}, "devDependencies": {"@scope/tool": "1"}},
    "node_modules/express": {"version": "4.17.1", "dependencies": {"qs": "6.7.0"}},
    "node_modules/qs": {"version": "6.7.0"},
    "node_modules/@scope/tool": {"version": "1.0.0", "dev": True},
}}


def test_package_lock_v3_direct_transitive_and_scoped_names():
    sb = read_package_lock(json.dumps(LOCK_V3))
    c = sb.components
    assert c["pkg:npm/express@4.17.1"].direct and not c["pkg:npm/qs@6.7.0"].direct
    assert c["pkg:npm/%40scope/tool@1.0.0"].scope == "dev"
    assert sb.deps == {("pkg:npm/express@4.17.1", "pkg:npm/qs@6.7.0")}


def test_cargo_lock_skips_workspace_members():
    text = '''
[[package]]
name = "myapp"
version = "0.1.0"
dependencies = ["serde", "tokio 1.0.0"]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "tokio"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["serde"]
'''
    sb = read_cargo_lock(text)
    assert set(sb.components) == {"pkg:cargo/serde@1.0.0", "pkg:cargo/tokio@1.0.0"}
    assert all(c.direct for c in sb.components.values())
    assert sb.deps == {("pkg:cargo/tokio@1.0.0", "pkg:cargo/serde@1.0.0")}


def test_uv_lock_normalises_names_and_dev_scope():
    text = '''
[[package]]
name = "proj"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "Requests" }]
[package.dev-dependencies]
dev = [{ name = "pytest" }]

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "urllib3" }]

[[package]]
name = "urllib3"
version = "1.26.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.0.0"
source = { registry = "https://pypi.org/simple" }
'''
    sb = read_uv_lock(text)
    c = sb.components
    assert c["pkg:pypi/requests@2.31.0"].direct and c["pkg:pypi/pytest@8.0.0"].scope == "dev"
    assert ("pkg:pypi/requests@2.31.0", "pkg:pypi/urllib3@1.26.0") in sb.deps


def test_cyclonedx_and_spdx():
    cdx = {"bomFormat": "CycloneDX", "metadata": {"component": {"bom-ref": "root", "name": "svc"}},
           "components": [{"bom-ref": "a", "purl": "pkg:maven/org.apache.struts/struts2-core@2.5.10"},
                          {"bom-ref": "b", "purl": "pkg:maven/ognl/ognl@3.1.12"}],
           "dependencies": [{"ref": "root", "dependsOn": ["a"]}, {"ref": "a", "dependsOn": ["b"]}]}
    sb = read_cyclonedx(cdx)
    assert sb.components["pkg:maven/org.apache.struts/struts2-core@2.5.10"].direct
    assert sb.deps == {("pkg:maven/org.apache.struts/struts2-core@2.5.10", "pkg:maven/ognl/ognl@3.1.12")}
    spdx = {"spdxVersion": "SPDX-2.3", "name": "doc", "documentDescribes": ["SPDXRef-root"],
            "packages": [{"SPDXID": "SPDXRef-x", "externalRefs": [{"referenceType": "purl",
                                                                  "referenceLocator": "pkg:pypi/Django@3.2.0"}]}],
            "relationships": [{"spdxElementId": "SPDXRef-root", "relationshipType": "DEPENDS_ON",
                               "relatedSpdxElement": "SPDXRef-x"}]}
    assert read_spdx(spdx).components["pkg:pypi/django@3.2.0"].direct
    assert from_purl("pkg:npm/%40a/b@1.0.0?x=1") == ("npm", "@a/b", "1.0.0")


def test_match_finds_malicious_and_kev_with_path():
    sb = read_package_lock(json.dumps(LOCK_V3))
    adv = {"pkg:npm/qs": [{"advisory": "GHSA-qs", "kind": "vulnerability", "summary": "proto pollution",
                           "status": "active", "versions": None, "all_versions": False,
                           "ranges": '[{"type":"SEMVER","events":[{"introduced":"6.7.0"},{"fixed":"6.7.3"}]}]'}],
           "pkg:npm/express": [{"advisory": "MAL-1", "kind": "malicious-package", "summary": "bad", "status": "active",
                                "ranges": None, "versions": ["4.17.1"], "all_versions": False}]}
    cves = {"GHSA-qs": [{"cve": "CVE-2022-24999", "kev": True, "epss": 0.5, "ransomware": "Unknown"}]}
    f = match(sb, adv, cves)
    assert [x["advisory"] for x in f] == ["MAL-1", "GHSA-qs"]          # malicious first, then KEV
    assert f[1]["path"] == ["pkg:npm/express@4.17.1", "pkg:npm/qs@6.7.0"] and f[1]["kev"]
