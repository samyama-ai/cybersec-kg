"""Paper metadata cleaning: each rule on a small case, and the committed export carries its results."""
import json
from pathlib import Path

import pytest

from etl.sources.research_clean import OFF_TOPIC, clean, clean_title, duplicates, read_corrections, same_work

DATA = Path(__file__).resolve().parents[1] / "data" / "research"


def test_titles():
    assert clean_title("Howard: A Dynamic Excavator.") == ("Howard: A Dynamic Excavator", ["trailing full stop"])
    assert clean_title("Malicious unit : Why")[0] == "Malicious unit: Why"
    assert clean_title("Phantom Trails:Practical Discovery")[0] == "Phantom Trails: Practical Discovery"
    assert clean_title("\U0001f9dcSiren's Song")[0] == "Siren's Song"
    assert clean_title("Defenses against Prompt Injection: [Dataset/Tool Paper]")[0] == "Defenses against Prompt Injection"
    assert clean_title("Handshake Privacy for TLS 1.3 - Technical report")[0] == "Handshake Privacy for TLS 1.3"
    for kept in ['"Operator, can you hear me?" A Faithful Line', "Wait... what?", "SoK: Eternal War in Memory",
                 "TLS 1.3: a v2.0 look"]:
        assert clean_title(kept) == (kept, [])


def test_same_work():
    assert same_work("File Notification Attacks on the File-Notification System", "File notification attacks on the "
                     "file notification systems")
    assert same_work("Rust for Embedded Systems: Current State, Challenges and Open Problems (Extended Report)",
                     "Rust for Embedded Systems: Current State and Open Problems")
    assert not same_work("SoK: Eternal War in Memory", "Eternal War in Memory")      # a magazine piece, kept apart
    assert not same_work("Fuzzing the Linux kernel", "Fuzzing the BSD kernel")


def test_duplicates_keep_the_published_version():
    papers = [{"id": "W1", "title": "X: a study", "type": "preprint", "doi": "https://doi.org/10.48550/arxiv.1",
               "cited_by": 900},
              {"id": "W2", "title": "X: A Study", "type": "conference-paper", "venue": "CCS", "cited_by": 10},
              {"id": "W3", "title": "X: a study", "type": "artifact"}]
    assert duplicates(papers) == {"W1": "W2"}        # an artifact is never a duplicate


def test_clean_moves_repositories_corrects_with_evidence_and_marks():
    papers = [{"id": "W1", "title": "A.", "venue": "arXiv (Cornell University)", "type": "preprint",
               "doi": "https://doi.org/10.48550/arxiv.1708.08519", "oa_url": "https://doi.org/10.1/b"},
              {"id": "W2", "title": "Artifact for the paper A", "type": "article", "venue": "Zenodo"},
              {"id": "W3", "title": "B", "type": "software"},
              {"id": "W4", "title": "C", "doi": "https://doi.org/10.1/b", "venue": "CCS"},
              {"id": "W4389636360", "title": "D", "year": 2027}]
    works = {"W1": {"venue_type": "repository"}, "W2": {"venue_type": "repository"}}
    corr = [{"id": "W4389636360", "field": "year", "value": 2026, "evidence": "x"}]
    out, stats = clean(papers, works, corr)
    w1, w2, w3, w4, w5 = out
    assert w1["title"] == "A" and w1["repository"] == "arXiv (Cornell University)" and "venue" not in w1
    assert w1["oa_url"] == "https://arxiv.org/pdf/1708.08519"     # it was W4's DOI
    assert w2["type"] == "artifact" and w2["openalex_type"] == "article" and w2["repository"] == "Zenodo"
    assert w3["type"] == "artifact" and w3["openalex_type"] == "software"
    assert w4 == papers[3] and "duplicate_of" not in w4
    assert w5["year"] == 2026 and w5["off_topic"] is True
    assert stats["type: artifact"] == 2 and stats["year: corrected (hand)"] == 1 and stats["off_topic"] == 1
    assert [p["id"] for p in out] == [p["id"] for p in papers] and papers[0]["title"] == "A."   # input untouched
    with pytest.raises(ValueError, match="not an exported paper"):
        clean(papers, works, [{"id": "W9", "field": "year", "value": 1, "evidence": "x"}])


def test_corrections_need_evidence(tmp_path):
    f = tmp_path / "c.jsonl"
    f.write_text(json.dumps({"id": "W1", "field": "year", "value": 2012}) + "\n")
    with pytest.raises(ValueError, match="has no evidence"):
        read_corrections(f)
    assert read_corrections(tmp_path / "none.jsonl") == []


def test_the_committed_export_is_cleaned():
    papers = [json.loads(line) for line in (DATA / "papers.jsonl").read_text(encoding="utf-8").splitlines()]
    meta = json.loads((DATA / "meta.json").read_text(encoding="utf-8"))
    by_id = {p["id"]: p for p in papers}
    assert len(papers) == meta["papers"] == 417                        # nothing removed: counts are frozen
    assert all(p.get("year") and p["year"] <= 2026 for p in papers)
    assert all(clean_title(p["title"])[1] == [] for p in papers)
    assert all(by_id[p["duplicate_of"]].get("duplicate_of") is None for p in papers if "duplicate_of" in p)
    assert sum("duplicate_of" in p for p in papers) == meta["cleaning"]["duplicate_of"] == 9
    assert {p["id"] for p in papers if p.get("off_topic")} == set(OFF_TOPIC)
    assert not any(p.get("venue") == p.get("repository") for p in papers if "repository" in p)
    links = sum(len(f.read_text().splitlines()) for f in DATA.glob("links-*.jsonl"))
    assert links == meta["links"] == 506 and not (DATA / "links.jsonl").exists()
    corrections = read_corrections(DATA / "corrections.jsonl")
    assert all(by_id[c["id"]][c["field"]] == c["value"] for c in corrections)
