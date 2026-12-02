"""Read a lockfile or SBOM into one shape: components plus who-depends-on-whom.

Supported (picked by file name, or by content for JSON):
    package-lock.json   npm lockfile v1, v2 and v3
    Cargo.lock          Rust
    uv.lock             Python (uv)
    *.cdx.json / bom.json / any CycloneDX JSON
    *.spdx.json / any SPDX 2.x JSON

A component is keyed by its purl with version ("pkg:npm/lodash@4.17.20").
`direct` is True for what the project itself declares; everything else is
transitive. The package id without version is what cybersec-kg names a
Package node, so matching is an exact lookup.
"""
from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, unquote

ECOSYSTEM = {"npm": "npm", "pypi": "PyPI", "cargo": "crates.io", "maven": "Maven", "golang": "Go"}


@dataclass
class Component:
    name: str
    version: str
    ptype: str               # purl type: npm, pypi, cargo, maven, golang, ...
    direct: bool = False
    scope: str = "runtime"   # runtime | dev | optional

    @property
    def package_id(self) -> str:
        return package_purl(self.ptype, self.name)

    @property
    def key(self) -> str:
        return f"{self.package_id}@{self.version}"

    @property
    def ecosystem(self) -> str | None:
        return ECOSYSTEM.get(self.ptype)


@dataclass
class Sbom:
    format: str
    root: str
    components: dict[str, Component] = field(default_factory=dict)
    deps: set[tuple[str, str]] = field(default_factory=set)   # (parent key, child key)

    def add(self, c: Component) -> str:
        cur = self.components.get(c.key)
        if cur is None:
            self.components[c.key] = c
        else:
            cur.direct = cur.direct or c.direct
            if c.scope == "runtime":
                cur.scope = "runtime"
        return c.key


def pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()      # PEP 503


def package_purl(ptype: str, name: str) -> str:
    if ptype == "npm":
        return "pkg:npm/" + quote(name, safe="/") if name.startswith("@") else f"pkg:npm/{name}"
    if ptype == "pypi":
        return f"pkg:pypi/{pypi_name(name)}"
    if ptype == "maven" and ":" in name:
        return "pkg:maven/" + name.replace(":", "/", 1)
    return f"pkg:{ptype}/{name}"


def from_purl(purl: str) -> tuple[str, str, str] | None:
    """'pkg:npm/%40a/b@1.0.0?x#y' -> ('npm', '@a/b', '1.0.0')."""
    m = re.match(r"^pkg:([a-zA-Z0-9.+-]+)/([^@?#]+)(?:@([^?#]+))?", purl or "")
    if not m or not m[3]:
        return None
    ptype, name = m[1].lower(), unquote(m[2])
    if ptype == "maven":
        name = name.replace("/", ":", 1)
    return ptype, name, unquote(m[3])


# ---------------------------------------------------------------- npm

def _npm_name(path: str) -> str:
    return path.rsplit("node_modules/", 1)[-1]


def read_package_lock(text: str) -> Sbom:
    d = json.loads(text)
    sb = Sbom("package-lock.json", d.get("name") or "project")
    pk = d.get("packages")
    if pk:  # lockfile v2 / v3: flat map of install paths
        root = pk.get("", {})
        direct = {**{n: "runtime" for n in root.get("dependencies", {})},
                  **{n: "optional" for n in root.get("optionalDependencies", {})},
                  **{n: "dev" for n in root.get("devDependencies", {})}}
        keys: dict[str, str] = {}
        for path, meta in pk.items():
            if not path or meta.get("link") or "version" not in meta:
                continue
            name = meta.get("name") or _npm_name(path)
            top = path == f"node_modules/{name}"
            scope = "dev" if meta.get("dev") else "optional" if meta.get("optional") else "runtime"
            keys[path] = sb.add(Component(name, meta["version"], "npm", direct=top and name in direct, scope=scope))
        for path, meta in pk.items():
            parent = keys.get(path)
            for dep in {**meta.get("dependencies", {}), **meta.get("optionalDependencies", {})}:
                # node resolution: nearest node_modules/<dep> walking up from this path
                base = path
                while True:
                    cand = f"{base}/node_modules/{dep}" if base else f"node_modules/{dep}"
                    if cand in keys:
                        if parent:
                            sb.deps.add((parent, keys[cand]))
                        break
                    if not base:
                        break
                    base = base.rsplit("/node_modules/", 1)[0] if "/node_modules/" in base else ""
        return sb
    # lockfile v1: nested "dependencies"
    def walk(deps: dict, parent: str | None, top: bool):
        for name, meta in deps.items():
            if "version" not in meta or str(meta["version"]).startswith(("file:", "git", "link:")):
                continue
            k = sb.add(Component(name, meta["version"], "npm", direct=top and not parent,
                                 scope="dev" if meta.get("dev") else "runtime"))
            if parent:
                sb.deps.add((parent, k))
            walk(meta.get("dependencies", {}), k, False)
    walk(d.get("dependencies", {}), None, True)
    return sb


# ---------------------------------------------------------------- Cargo.lock / uv.lock

def read_cargo_lock(text: str) -> Sbom:
    d = tomllib.loads(text)
    pkgs = d.get("package", [])
    sb = Sbom("Cargo.lock", "workspace")
    by_name: dict[str, list[dict]] = {}
    for p in pkgs:
        by_name.setdefault(p["name"], []).append(p)
    roots = {p["name"] for p in pkgs if "source" not in p}          # workspace members
    sb.root = ", ".join(sorted(roots)) or "workspace"

    def resolve(ref: str) -> dict | None:
        parts = ref.split(" ")
        cands = by_name.get(parts[0], [])
        if len(parts) > 1:
            cands = [c for c in cands if c["version"] == parts[1]] or cands
        return cands[0] if cands else None

    key = {}
    for p in pkgs:
        if "source" in p and str(p["source"]).startswith("registry+"):
            key[(p["name"], p["version"])] = sb.add(Component(p["name"], p["version"], "cargo"))
    for p in pkgs:
        src = key.get((p["name"], p["version"]))
        for ref in p.get("dependencies", []):
            child = resolve(ref)
            ck = key.get((child["name"], child["version"])) if child else None
            if not ck:
                continue
            if p["name"] in roots and "source" not in p:
                sb.components[ck].direct = True
            elif src:
                sb.deps.add((src, ck))
    return sb


def read_uv_lock(text: str) -> Sbom:
    d = tomllib.loads(text)
    pkgs = d.get("package", [])
    sb = Sbom("uv.lock", "project")
    roots = [p for p in pkgs if (p.get("source") or {}).keys() & {"editable", "virtual"}]
    sb.root = ", ".join(p["name"] for p in roots) or "project"
    key = {}
    for p in pkgs:
        if "registry" in (p.get("source") or {}):
            key[pypi_name(p["name"])] = sb.add(Component(p["name"], p["version"], "pypi"))

    def deps_of(p: dict) -> list[tuple[str, str]]:
        out = [(x["name"], "runtime") for x in p.get("dependencies", [])]
        for group in (p.get("optional-dependencies") or {}).values():
            out += [(x["name"], "optional") for x in group]
        for group in (p.get("dev-dependencies") or {}).values():
            out += [(x["name"], "dev") for x in group]
        return out

    root_scopes: dict[str, set[str]] = {}
    for p in pkgs:
        pk = key.get(pypi_name(p["name"]))
        for name, scope in deps_of(p):
            ck = key.get(pypi_name(name))
            if not ck:
                continue
            if p in roots:
                root_scopes.setdefault(ck, set()).add(scope)
            elif pk:
                sb.deps.add((pk, ck))
    for ck, scopes in root_scopes.items():
        c = sb.components[ck]
        c.direct = True
        c.scope = "runtime" if "runtime" in scopes else sorted(scopes)[0]
    return sb


# ---------------------------------------------------------------- CycloneDX / SPDX

def read_cyclonedx(d: dict) -> Sbom:
    root = (d.get("metadata") or {}).get("component") or {}
    sb = Sbom("CycloneDX", root.get("name") or "sbom")
    ref_key = {}
    for c in d.get("components", []):
        parsed = from_purl(c.get("purl", ""))
        if parsed:
            ref_key[c.get("bom-ref") or c["purl"]] = sb.add(Component(parsed[1], parsed[2], parsed[0]))
    root_ref = root.get("bom-ref")
    for dep in d.get("dependencies", []):
        for child in dep.get("dependsOn", []):
            ck = ref_key.get(child)
            if not ck:
                continue
            if dep.get("ref") == root_ref:
                sb.components[ck].direct = True
            elif dep.get("ref") in ref_key:
                sb.deps.add((ref_key[dep["ref"]], ck))
    return sb


def read_spdx(d: dict) -> Sbom:
    sb = Sbom("SPDX", d.get("name") or "sbom")
    spdx_key, described = {}, set(d.get("documentDescribes") or [])
    for p in d.get("packages", []):
        purl = next((r.get("referenceLocator") for r in p.get("externalRefs", [])
                     if r.get("referenceType") == "purl"), None)
        parsed = from_purl(purl or "")
        if parsed:
            spdx_key[p["SPDXID"]] = sb.add(Component(parsed[1], parsed[2], parsed[0]))
    for r in d.get("relationships", []):
        a, t, b = r.get("spdxElementId"), r.get("relationshipType"), r.get("relatedSpdxElement")
        if t == "DESCRIBES":
            described.add(b)
            continue
        if t == "DEPENDENCY_OF":
            a, b = b, a
        elif t != "DEPENDS_ON":
            continue
        if b in spdx_key and a in spdx_key:
            sb.deps.add((spdx_key[a], spdx_key[b]))
        elif b in spdx_key and (a in described or a == "SPDXRef-DOCUMENT"):
            sb.components[spdx_key[b]].direct = True
    return sb


def read(path: Path) -> Sbom:
    text = path.read_text()
    name = path.name.lower()
    if name == "cargo.lock":
        return read_cargo_lock(text)
    if name == "uv.lock":
        return read_uv_lock(text)
    if name == "package-lock.json" or name == "npm-shrinkwrap.json":
        return read_package_lock(text)
    d = json.loads(text)
    if d.get("bomFormat") == "CycloneDX":
        return read_cyclonedx(d)
    if str(d.get("spdxVersion", "")).startswith("SPDX-"):
        return read_spdx(d)
    if "lockfileVersion" in d:
        return read_package_lock(text)
    raise ValueError(f"{path}: not a supported lockfile or SBOM")
