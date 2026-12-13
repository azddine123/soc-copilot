"""Recherche documentaire : top-k, plafond par document, score et contexte."""

from typing import Any

import pytest

from src.core.tokens import count_tokens
from src.rag.retriever import RetrievedChunk, Retriever, format_context


class FakeEmbedder:
    def __init__(self) -> None:
        self.queries: list[str] = []

    def embed_query(self, text: str) -> list[float]:
        self.queries.append(text)
        return [0.1, 0.2]


class FakeCollection:
    """Réponse de ``collection.query`` déjà triée par distance croissante."""

    def __init__(self, rows: list[tuple[str, float]]) -> None:
        self.rows = rows
        self.calls: list[dict[str, Any]] = []

    def query(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        rows = self.rows[: kwargs["n_results"]]
        return {
            "ids": [[chunk_id for chunk_id, _ in rows]],
            "distances": [[distance for _, distance in rows]],
            "documents": [[f"texte de {chunk_id}" for chunk_id, _ in rows]],
            "metadatas": [
                [
                    {
                        "doc_id": chunk_id.split("#")[0],
                        "source": "attack",
                        "title": f"titre {chunk_id.split('#')[0]}",
                    }
                    for chunk_id, _ in rows
                ]
            ],
        }


ROWS = [
    ("T1003.001#0", 0.30),
    ("T1003.001#1", 0.32),
    ("T1003.001#2", 0.34),
    ("T1003#0", 0.40),
    ("T1003.001#3", 0.41),
    ("S0002#0", 0.50),
    ("T1003.002#0", 0.55),
    ("M1043#0", 0.60),
]


def test_search_keeps_at_most_two_chunks_per_document() -> None:
    collection = FakeCollection(ROWS)
    embedder = FakeEmbedder()
    retriever = Retriever(collection, embedder, k=5, max_per_doc=2)
    chunks = retriever.search("dump lsass")
    assert embedder.queries == ["dump lsass"]
    assert collection.calls[0]["n_results"] == 20
    assert collection.calls[0]["query_embeddings"] == [[0.1, 0.2]]
    assert [c.chunk_id for c in chunks] == [
        "T1003.001#0",
        "T1003.001#1",
        "T1003#0",
        "S0002#0",
        "T1003.002#0",
    ]
    assert [c.rank for c in chunks] == [1, 2, 3, 4, 5]
    assert chunks[0].doc_id == "T1003.001"
    assert chunks[0].text == "texte de T1003.001#0"
    assert chunks[0].metadata["source"] == "attack"


def test_score_is_one_minus_half_distance() -> None:
    chunks = Retriever(FakeCollection(ROWS), FakeEmbedder(), k=1, max_per_doc=2).search("q")
    assert chunks[0].score == pytest.approx(0.85)


def _chunk(rank: int, text: str) -> RetrievedChunk:
    return RetrievedChunk(
        rank=rank,
        chunk_id=f"T{rank}#0",
        doc_id=f"T{rank}",
        source="attack",
        title=f"Titre {rank}",
        text=text,
        score=0.9,
        metadata={},
    )


def test_context_respects_token_budget() -> None:
    chunks = [_chunk(rank, "mot " * 280) for rank in range(1, 6)]
    context, tokens, used = format_context(chunks, max_tokens=700)
    assert tokens == count_tokens(context) <= 700
    assert used == 2
    assert context.startswith("[T1] Titre 1 (attack)\n")
    assert "[T2] Titre 2 (attack)" in context
    assert "[T3]" not in context


def test_context_with_no_chunk_is_empty() -> None:
    assert format_context([], max_tokens=1500) == ("", 0, 0)


def test_search_exposes_query_embedding_cost() -> None:
    embedder = FakeEmbedder()
    embedder.last_tokens, embedder.last_from_cache = 7, True  # type: ignore[attr-defined]
    retriever = Retriever(FakeCollection(ROWS), embedder, k=1, max_per_doc=2)
    retriever.search("q")
    assert retriever.last_embedding_tokens == 7
    assert retriever.last_embedding_from_cache is True


def test_five_full_chunks_with_the_longest_header_fit_the_rag_budget() -> None:
    from src.core.config import get_settings
    from src.core.tokens import truncate_to_tokens

    settings = get_settings()
    full = truncate_to_tokens("lsass " * 400, settings.rag.chunk_max_tokens)
    chunks = [
        RetrievedChunk(
            rank,
            f"0d894093-71bc-43c3-8c4d-ecfc28dcf5d{rank}#3",
            f"0d894093-71bc-43c3-8c4d-ecfc28dcf5d{rank}",
            "sigma",
            "Very Long Sigma Rule Title About Suspicious Process Access To LSASS Memory " * 3,
            full,
            0.8,
        )
        for rank in range(1, settings.rag.top_k + 1)
    ]
    _, tokens, used = format_context(chunks, max_tokens=settings.token_budget.rag_context)
    assert used == settings.rag.top_k  # le k effectif est bien k
    assert tokens <= settings.token_budget.rag_context


def test_empty_query_is_not_sent_to_the_embedding_api() -> None:
    embedder = FakeEmbedder()
    retriever = Retriever(FakeCollection(ROWS), embedder, k=5, max_per_doc=2)
    assert retriever.search("   \n") == []
    assert embedder.queries == []


def test_retriever_search_accepts_a_smaller_k() -> None:
    collection = FakeCollection(ROWS)
    retriever = Retriever(collection, FakeEmbedder(), k=5, max_per_doc=2)
    chunks = retriever.search("dump lsass", k=3)
    assert [c.rank for c in chunks] == [1, 2, 3]
    assert collection.calls[0]["n_results"] == 12
    assert len(retriever.search("dump lsass")) == 5  # k du constructeur par défaut
