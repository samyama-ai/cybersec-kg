"""Embed registry text for vector search, with a local open model.

    python -m etl.embed                         # build/ -> build/embeddings.jsonl
    python -m etl.embed --build build-full

Which text is embedded (only what the schema declares a vector index for):

    CWE, CAPEC, Technique     name + description
    DetectionRule             title + description
    CVE                       description, for the CVEs in CISA KEV only

The model is `nomic-embed-text` (Apache-2.0, 768 dimensions) served by a
local Ollama (`OLLAMA_URL`, default http://localhost:11434). Documents get the
model's `search_document: ` prefix; a question embedded later to search them
gets `search_query: ` (see `query_text`).

Embeddings are kept out of the build itself, which stays offline and
deterministic: this writes `<build>/embeddings.jsonl` (label, id, vector) and
`<build>/embeddings.meta.json` (model, its digest, counts, and the SHA-256 of
each embedded text), and `etl.snapshot` attaches the vectors as an `embedding`
property, after checking each node's text still has that hash. Every vector
is cached in `embeddings/<model>.jsonl` under the SHA-256 of its text and the
model digest, so a rebuild re-embeds only text that changed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODEL = "nomic-embed-text"
DIMENSIONS = 768
BATCH = 64
LABELS = ("CWE", "CAPEC", "Technique", "DetectionRule", "CVE")


def ollama_url() -> str:
    return os.environ.get("OLLAMA_URL", "http://localhost:11434").rstrip("/")


def document_text(label: str, p: dict) -> str | None:
    """The text a node is embedded from, or None; a field that is not a string is ignored, not embedded."""
    if label == "CVE":
        if not p.get("in_kev"):
            return None
        fields = ("description",)
    elif label == "DetectionRule":
        fields = ("title", "description")
    else:
        fields = ("name", "description")
    body = ". ".join(x for x in (p.get(f) for f in fields) if isinstance(x, str) and x)
    return f"search_document: {body.strip()}" if body.strip() else None


def query_text(question: str) -> str:
    return f"search_query: {question.strip()}"


def _ollama_name(model: str) -> str:
    """The name Ollama resolves a request for `model` to: an untagged name means `:latest`."""
    return model if ":" in model else f"{model}:latest"


def model_digest(model: str = MODEL) -> str:
    """Digest of exactly the model `embed` asks for (not some other tag of the same name)."""
    with urllib.request.urlopen(f"{ollama_url()}/api/tags", timeout=30) as r:
        for m in json.loads(r.read())["models"]:
            if m["name"] == _ollama_name(model):
                return m["digest"]
    raise SystemExit(f"model {_ollama_name(model)} is not available in Ollama at {ollama_url()}: "
                     f"run `ollama pull {model}`")


def embed(texts: list[str], model: str = MODEL, tries: int = 3) -> list[list[float]]:
    body = json.dumps({"model": _ollama_name(model), "input": texts}).encode()
    req = urllib.request.Request(f"{ollama_url()}/api/embed", data=body, headers={"Content-Type": "application/json"})
    for attempt in range(1, tries + 1):
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                vecs = json.loads(r.read())["embeddings"]
            break
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:   # a busy or restarting Ollama
            if attempt == tries:
                raise RuntimeError(f"Ollama at {ollama_url()} did not embed a batch after {tries} tries: {e}") from e
            time.sleep(5 * attempt)
    if len(vecs) != len(texts):
        raise RuntimeError(f"asked for {len(texts)} vectors, got {len(vecs)}")
    wrong = sorted({len(v) for v in vecs if len(v) != DIMENSIONS})
    if wrong:
        raise RuntimeError(f"expected vectors of {DIMENSIONS} dimensions, got some of {wrong}")
    return vecs


def text_hash(text: str) -> str:
    """What embeddings.meta.json records per vector, so a snapshot can tell a vector made from other text."""
    return hashlib.sha256(text.encode()).hexdigest()


def _key(text: str, digest: str) -> str:
    return hashlib.sha256(f"{digest}\n{text}".encode()).hexdigest()


def load_cache(cache_file: Path) -> tuple[dict[str, list[float]], int]:
    """The cached vectors, and how many lines were unreadable (a run killed mid-write leaves a partial last line)."""
    cache: dict[str, list[float]] = {}
    bad = 0
    if not cache_file.exists():
        return cache, bad
    with cache_file.open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                c = json.loads(line)
                k, v = c["key"], c["v"]
            except (ValueError, KeyError, TypeError):
                bad += 1
                continue
            if isinstance(k, str) and isinstance(v, list) and len(v) == DIMENSIONS:
                cache[k] = v
            else:
                bad += 1
    return cache, bad


def _write_atomic(path: Path, lines) -> None:
    tmp = path.with_name(path.name + ".tmp")
    try:
        with tmp.open("w", encoding="utf-8") as f:
            for line in lines:
                f.write(line)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def wanted_texts(build: Path) -> tuple[list[tuple[str, str, str]], int]:
    """(label, id, text) for every node that gets a vector, in build order; and how many lacked a string id."""
    wanted: list[tuple[str, str, str]] = []
    no_id = 0
    with (build / "nodes.jsonl").open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            n = json.loads(line)
            labels, props = n.get("labels") or [None], n.get("props") or {}
            if labels[0] not in LABELS:
                continue
            t = document_text(labels[0], props)
            if not t:
                continue
            if not isinstance(props.get("id"), str):
                no_id += 1
                continue
            wanted.append((labels[0], props["id"], t))
    return wanted, no_id


def run(build: Path, cache_dir: Path, log=print) -> dict:
    digest = model_digest()
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_file = cache_dir / f"{MODEL}.jsonl"
    cache, bad = load_cache(cache_file)
    if bad:   # rewrite without the unreadable lines, so appending below cannot extend a partial one
        log(f"cache {cache_file}: {bad:,} unreadable line(s) dropped; their texts are embedded again")
        _write_atomic(cache_file, (json.dumps({"key": k, "v": v}) + "\n" for k, v in cache.items()))
    wanted, no_id = wanted_texts(build)
    if no_id:
        log(f"{no_id:,} node(s) with embeddable text but no string id: skipped")
    distinct = {t for _, _, t in wanted}
    todo = sorted(t for t in distinct if _key(t, digest) not in cache)
    log(f"{len(wanted):,} texts ({len(distinct):,} distinct): {len(distinct) - len(todo):,} distinct cached, "
        f"{len(todo):,} to embed")
    t0 = time.time()
    with cache_file.open("a", encoding="utf-8") as f:
        for i in range(0, len(todo), BATCH):
            chunk = todo[i:i + BATCH]
            for t, v in zip(chunk, embed(chunk)):
                k = _key(t, digest)
                cache[k] = v
                f.write(json.dumps({"key": k, "v": v}) + "\n")
            f.flush()   # a batch is either on disk whole or re-embedded next run
            done = i + len(chunk)
            if done % (BATCH * 20) == 0 or done == len(todo):
                log(f"  embedded {done:,}/{len(todo):,} ({time.time() - t0:.0f} s)")
    counts: dict[str, int] = {}
    hashes: dict[str, dict[str, str]] = {}
    for label, ident, t in wanted:
        counts[label] = counts.get(label, 0) + 1
        hashes.setdefault(label, {})[ident] = text_hash(t)
    _write_atomic(build / "embeddings.jsonl",
                  (json.dumps({"label": label, "id": ident, "embedding": cache[_key(t, digest)]}) + "\n"
                   for label, ident, t in wanted))
    meta = {"model": MODEL, "digest": digest, "dimensions": DIMENSIONS, "counts": dict(sorted(counts.items())),
            "document_prefix": "search_document: ", "query_prefix": "search_query: ",
            "text_sha256": {k: dict(sorted(v.items())) for k, v in sorted(hashes.items())}}
    _write_atomic(build / "embeddings.meta.json", [json.dumps(meta, indent=2) + "\n"])
    return meta


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="embed registry text for vector search")
    ap.add_argument("--build", type=Path, default=Path(os.environ.get("CYBERSEC_BUILD_DIR", ROOT / "build")))
    ap.add_argument("--cache", type=Path, default=ROOT / "embeddings")
    a = ap.parse_args(argv)
    meta = run(a.build, a.cache, log=lambda m: print(m, flush=True))
    print(json.dumps({k: v for k, v in meta.items() if k != "text_sha256"}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
