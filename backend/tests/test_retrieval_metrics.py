"""Recall@k, MRR et correspondances Sigma par tag sur la vérité terrain Mordor (D51)."""

import json
from pathlib import Path

import pytest

from src.evaluation.retrieval_metrics import (
    AttackIncompleteError,
    CaseQuery,
    measure,
    recall_at_k,
    reciprocal_rank,
    sigma_tag_hits,
    technique_hit,
    write_measure,
)
from src.knowledge.catalog import IndexStatus
from src.rag.retriever import RetrievedChunk

COMPLETE = IndexStatus("v1", {"attack": [10, 10], "playbook": [2, 2], "sigma": [5, 5]})
ATTACK_ONLY = IndexStatus("v1", {"attack": [10, 10], "playbook": [0, 2], "sigma": [0, 5]})
NO_ATTACK = IndexStatus("v1", {"attack": [4, 10], "playbook": [0, 2], "sigma": [0, 5]})


def chunk(rank: int, doc_id: str, source: str = "attack", techniques: str = "") -> RetrievedChunk:
    metadata = {"source": source, "doc_id": doc_id}
    if techniques:
        metadata["techniques"] = techniques
    return RetrievedChunk(rank, f"{doc_id}#0", doc_id, source, doc_id, "", 0.8, metadata)


def test_parent_and_subtechnique_count_as_hit() -> None:
    assert technique_hit("T1003.006", {"T1003.006"})
    assert technique_hit("T1003", {"T1003.006"})
    assert technique_hit("T1003.006", {"T1003"})
    assert not technique_hit("T1003.001", {"T1003.006"})  # sœurs : pas de correspondance
    assert not technique_hit("M1026", {"T1003"})
    assert not technique_hit("cisa-ir-3", {"T1003"})


def test_recall_and_mrr_values() -> None:
    ranked = ["M1026", "T1059.001", "T1003", "S0002", "T1003.006"]
    assert recall_at_k(ranked, {"T1003.006", "T1021.002"}, 5) == 0.5
    assert recall_at_k(ranked, {"T1003.006", "T1021.002"}, 2) == 0.0
    assert recall_at_k(ranked, {"T1059.001"}, 5) == 1.0
    assert reciprocal_rank(ranked, {"T1003.006"}) == pytest.approx(1 / 3)
    assert reciprocal_rank(ranked, {"T1021"}) == 0.0
    with pytest.raises(ValueError, match="attendue"):
        recall_at_k(ranked, set(), 5)


def test_sigma_tag_hits_are_counted_separately() -> None:
    chunks = [
        chunk(1, "T1003.006"),
        chunk(2, "uuid-1", "sigma", "T1003.006,T1003"),
        chunk(3, "uuid-2", "sigma", "T1059.001"),
        chunk(4, "uuid-3", "sigma", "T1003"),
        chunk(5, "uuid-4", "sigma"),
    ]
    assert sigma_tag_hits(chunks, {"T1003.006"}) == 2
    # Un extrait Sigma ne compte jamais dans le Recall ATT&CK.
    ranked = [c.doc_id for c in chunks]
    assert recall_at_k(ranked, {"T1059.001"}, 5) == 0.0


def search_stub(query: str) -> list[RetrievedChunk]:
    return [chunk(1, "T1003.006"), chunk(2, "uuid-1", "sigma", "T1003.006"), chunk(3, "T1087")]


QUERIES = [
    CaseQuery("SDWIN-1", {"T1003.006"}, "dcsync"),
    CaseQuery("SDWIN-2", {"T1021.002"}, "smb"),
]


def test_measure_refuses_when_attack_incomplete() -> None:
    with pytest.raises(AttackIncompleteError, match="4 / 10"):
        measure(QUERIES, search_stub, NO_ATTACK, k=5, today="2026-11-26")


def test_measure_aggregates_cases() -> None:
    result = measure(QUERIES, search_stub, COMPLETE, k=5, today="2026-11-26")
    assert result["provisional"] is False
    assert result["mean"]["recall_at_k"] == 0.5
    assert result["mean"]["mrr"] == 0.5
    assert result["mean"]["sigma_tag_hits"] == 0.5
    assert result["mean"]["cases_with_sigma_tag_hit"] == 1
    assert result["cases"][0] == {
        "source_ref": "SDWIN-1",
        "expected": ["T1003.006"],
        "top_k": ["T1003.006", "uuid-1", "T1087"],
        "recall_at_k": 1.0,
        "reciprocal_rank": 1.0,
        "sigma_tag_hits": 1,
    }
    assert result["kb_version"] == "v1"
    assert result["coverage"] == COMPLETE.coverage
    assert result["k"] == 5


def test_partial_index_marks_result_provisional(tmp_path: Path) -> None:
    final = tmp_path / "retrieval_recall.json"
    final.write_text(json.dumps({"provisional": False, "marker": "définitif"}))
    result = measure(QUERIES, search_stub, ATTACK_ONLY, k=5, today="2026-11-26")
    assert result["provisional"] is True
    path = write_measure(result, tmp_path)
    assert path.name == "retrieval_recall.provisional.json"
    assert json.loads(final.read_text())["marker"] == "définitif"  # jamais écrasé
    complete = measure(QUERIES, search_stub, COMPLETE, k=5, today="2026-11-27")
    assert write_measure(complete, tmp_path) == final
    assert json.loads(final.read_text())["provisional"] is False
