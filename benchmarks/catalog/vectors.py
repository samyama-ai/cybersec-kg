"""The query vectors of the catalog's vector entries: their texts, query_vectors.json, and filling them in.

A catalog parameter cannot be a vector, so a vector entry's query holds a slot, `<query vector vsNN>`,
which `resolved` fills with the vector stored for that entry's text. The slot is not Cypher, so an
entry whose slot was never filled cannot run by mistake.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from etl.embed import MODEL

VECTOR_FILE = Path(__file__).with_name("query_vectors.json")
VECTOR_TEXTS = {
    "vs01": "stealing credentials from the memory of a running process",
    "vs02": "attacker injects SQL through a login form",
    "vs03": "ransomware encrypting files on network shares",
    "vs04": "authentication bypass in a VPN appliance",
    "vs05": "phishing email with a malicious link",
    "vs06": "lateral movement using remote desktop",
    "vs07": "PowerShell downloading and running a script from the internet",
    "vs08": "buffer overflow while parsing network packets",
    "vs09": "data exfiltration over DNS queries",
    "vs10": "remote code execution in Microsoft Exchange",
    "vs11": "deserialization of untrusted data",
    "vs12": "persistence through scheduled tasks",
    "vs13": "guessing passwords by brute force",
    "vs14": "hiding malicious code inside image files",
    "vs15": "remote code execution in Apache Struts",
}


MISSING_VECTOR = "$missing_vector"


def stored_vectors(path: Path | None = None, digest: str | None = None) -> dict:
    """The query vectors in `path` (default VECTOR_FILE) still current: same text, model and prefix, and,
    when `digest` is given (from `etl.embed.model_digest`), that exact model. Reading needs no Ollama."""
    path = path or VECTOR_FILE
    if not path.exists():
        return {}
    d = json.loads(path.read_text(encoding="utf-8"))
    if d.get("model") != MODEL or d.get("prefix") != "search_query: ":
        return {}
    if digest is not None and d.get("digest") != digest:
        return {}
    texts = d.get("texts") or {}
    return {k: v for k, v in (d.get("vectors") or {}).items()
            if k in VECTOR_TEXTS and texts.get(k) == VECTOR_TEXTS[k]}


VECTOR_SLOT = re.compile(r"<query vector (\w+)>")       # not Cypher: an unfilled slot cannot run


def resolved(entries: list[dict], path: Path | None = None) -> list[dict]:
    """The entries with each vector slot filled from `path` (query_vectors.json) as it is now; a vector
    that is missing or stale becomes MISSING_VECTOR, which --check fails and --write refuses (run --embed)."""
    vectors = stored_vectors(path)

    def literal(m: re.Match) -> str:
        vec = vectors.get(m[1])
        return MISSING_VECTOR if vec is None else "[" + ", ".join(f"{x:.6f}" for x in vec) + "]"
    return [{**e, "cypher": VECTOR_SLOT.sub(literal, e["cypher"])} for e in entries]


def embed() -> int:
    """(Re)compute VECTOR_FILE with the local Ollama, recording the model's digest."""
    from etl.embed import model_digest
    from mcp_server.tools import embed_query
    digest = model_digest()
    if stored_vectors() and not stored_vectors(digest=digest):   # same text, another build of the model
        print(f"note: {VECTOR_FILE.name} was written by another {MODEL} (not {digest[:12]}); the vector "
              "entries' answers may change, so re-bless them on an engine", file=sys.stderr)
    vectors = {k: embed_query(t) for k, t in VECTOR_TEXTS.items()}
    if model_digest() != digest:   # re-pulled mid-run: the vectors would be mixed
        raise SystemExit(f"the {MODEL} model changed while embedding; run --embed again")
    VECTOR_FILE.write_text(json.dumps({"model": MODEL, "digest": digest, "prefix": "search_query: ",
                                       "texts": VECTOR_TEXTS, "vectors": vectors}) + "\n", encoding="utf-8")
    print(f"wrote {VECTOR_FILE}: {len(VECTOR_TEXTS)} vectors (digest {digest[:12]}); re-bless the catalog")
    return 0
