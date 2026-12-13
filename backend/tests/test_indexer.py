"""Indexation ChromaDB : reprise sur empreinte, métadonnées de collection, reconstruction.

Les tests unitaires utilisent un faux client qui reproduit la petite partie de l'API Chroma
utilisée par l'indexeur (``chromadb-client`` n'a pas de mode en mémoire). Le test
d'intégration vérifie les mêmes appels sur le serveur de Compose.
"""

import os
import uuid
from typing import Any

import pytest

from src.knowledge.chunker import KnowledgeChunk
from src.knowledge.embeddings import EmbeddingError, EmbeddingQuotaExhaustedError
from src.knowledge.indexer import (
    CollectionMismatchError,
    collection_metadata,
    connect,
    coverage,
    index_chunks,
    open_collection,
)

EXPECTED = collection_metadata("gemini-embedding-2", 4, "attack-20.1+sigma-r+cisa-2021")


class FakeCollection:
    def __init__(self, name: str, metadata: dict[str, Any] | None) -> None:
        self.name = name
        self.metadata = metadata
        self.rows: dict[str, dict[str, Any]] = {}

    def get(self, ids=None, include=None, limit=None, offset=None):
        keys = [i for i in (ids if ids is not None else list(self.rows)) if i in self.rows]
        if ids is None and offset is not None:
            keys = keys[offset : offset + limit]
        return {
            "ids": keys,
            "metadatas": [self.rows[k]["metadata"] for k in keys],
            "embeddings": [self.rows[k]["embedding"] for k in keys],
            "documents": [self.rows[k]["document"] for k in keys],
        }

    def upsert(self, ids, embeddings, documents, metadatas):
        for i, e, d, m in zip(ids, embeddings, documents, metadatas, strict=True):
            self.rows[i] = {"embedding": e, "document": d, "metadata": m}

    def count(self):
        return len(self.rows)


class FakeClient:
    def __init__(self) -> None:
        self.collections: dict[str, FakeCollection] = {}

    def list_collections(self):
        return list(self.collections.values())

    def get_collection(self, name):
        return self.collections[name]

    def create_collection(self, name, metadata=None):
        self.collections[name] = FakeCollection(name, metadata)
        return self.collections[name]

    def delete_collection(self, name):
        del self.collections[name]


class FakeEmbedder:
    def __init__(self, fail_after: int | None = None, error: Exception | None = None) -> None:
        self.calls: list[list[str]] = []
        self.fail_after = fail_after
        self.error = error

    def embed(self, texts, task_type):
        if self.fail_after is not None and len(self.calls) >= self.fail_after:
            raise self.error or EmbeddingQuotaExhaustedError("quota")
        self.calls.append(list(texts))
        return [[float(len(t)), 0.0, 0.0, 1.0] for t in texts]


def _chunk(index: int, text: str | None = None) -> KnowledgeChunk:
    import hashlib

    body = text or f"chunk text {index}"
    return KnowledgeChunk(
        chunk_id=f"T1003#{index}",
        doc_id="T1003",
        source="attack",
        title="T1003 — OS Credential Dumping",
        text=body,
        metadata={
            "source": "attack",
            "doc_id": "T1003",
            "title": "T1003 — OS Credential Dumping",
            "tactics": "credential-access",
            "url": "u",
            "kb_version": "v",
            "chunk_index": index,
            "content_hash": hashlib.sha256(body.encode()).hexdigest(),
        },
    )


def test_index_skips_existing_chunks_with_same_hash():
    collection = FakeClient().create_collection("kb", EXPECTED)
    chunks = [_chunk(i) for i in range(5)]
    first = index_chunks(collection, chunks[:3], FakeEmbedder(), batch_size=2)
    assert (first.added, first.skipped, first.failed) == (3, 0, 0)

    embedder = FakeEmbedder()
    changed = [*chunks[:2], _chunk(2, "new text"), *chunks[3:]]
    second = index_chunks(collection, changed, embedder, batch_size=2)
    assert (second.added, second.skipped, second.failed) == (3, 2, 0)
    assert [text for call in embedder.calls for text in call] == [
        "new text",
        "chunk text 3",
        "chunk text 4",
    ]
    assert collection.rows["T1003#2"]["document"] == "new text"
    assert collection.count() == 5


def test_index_stops_cleanly_when_daily_quota_is_exhausted():
    collection = FakeClient().create_collection("kb", EXPECTED)
    report = index_chunks(
        collection, [_chunk(i) for i in range(5)], FakeEmbedder(fail_after=1), batch_size=2
    )
    assert (report.added, report.skipped, report.failed) == (2, 0, 3)
    assert report.quota_exhausted
    assert collection.count() == 2  # le lot réussi est déjà écrit : la reprise part de là


def test_index_counts_failed_batches_and_continues():
    collection = FakeClient().create_collection("kb", EXPECTED)
    embedder = FakeEmbedder(fail_after=0, error=EmbeddingError("HTTP 400"))
    report = index_chunks(collection, [_chunk(i) for i in range(3)], embedder, batch_size=2)
    assert (report.added, report.failed) == (0, 3)
    assert not report.quota_exhausted


def test_daily_budget_defers_the_rest():
    # Réserve de quota : au plus max_new extraits envoyés ; le reste attend le lendemain.
    collection = FakeClient().create_collection("kb", EXPECTED)
    embedder = FakeEmbedder()
    report = index_chunks(
        collection, [_chunk(i) for i in range(5)], embedder, batch_size=2, max_new=3
    )
    assert (report.added, report.deferred, report.failed) == (3, 2, 0)
    assert [len(call) for call in embedder.calls] == [2, 1]
    assert not report.complete
    again = index_chunks(collection, [_chunk(i) for i in range(5)], FakeEmbedder(), max_new=3)
    assert (again.added, again.skipped, again.deferred) == (2, 3, 0)
    assert again.complete


def test_coverage_counts_indexed_chunks_per_source():
    collection = FakeClient().create_collection("kb", EXPECTED)
    chunks = [_chunk(i) for i in range(3)]
    sigma = KnowledgeChunk(**{**chunks[0].__dict__, "chunk_id": "uuid#0", "source": "sigma"})
    index_chunks(collection, chunks[:2], FakeEmbedder())
    assert coverage(collection, [*chunks, sigma]) == {"attack": (2, 3), "sigma": (0, 1)}


def test_index_refuses_mismatched_collection_metadata():
    client = FakeClient()
    open_collection(client, "kb", EXPECTED)
    other = collection_metadata("gemini-embedding-2", 3072, "attack-20.1+sigma-r+cisa-2021")
    with pytest.raises(CollectionMismatchError, match="--rebuild"):
        open_collection(client, "kb", other)


def test_rebuild_recreates_collection():
    client = FakeClient()
    collection = open_collection(client, "kb", EXPECTED)
    index_chunks(collection, [_chunk(0)], FakeEmbedder())
    other = collection_metadata("gemini-embedding-2", 4, "attack-21.0+sigma-r+cisa-2021")
    rebuilt = open_collection(client, "kb", other, rebuild=True)
    assert rebuilt.count() == 0
    assert rebuilt.metadata == other
    assert open_collection(client, "kb", other) is client.collections["kb"]  # réouverture


@pytest.mark.integration
def test_round_trip_on_chroma_server():
    host = os.environ.get("TEST_CHROMA_HOST", "localhost")
    port = int(os.environ.get("TEST_CHROMA_PORT", "8001"))
    try:
        client = connect(host, port)
        client.heartbeat()
    except Exception as exc:  # serveur absent : test non applicable
        pytest.skip(f"ChromaDB injoignable sur {host}:{port} ({exc})")
    name = f"test_kb_{uuid.uuid4().hex[:8]}"
    try:
        collection = open_collection(client, name, EXPECTED)
        chunks = [_chunk(i) for i in range(3)]
        assert index_chunks(collection, chunks, FakeEmbedder(), batch_size=2).added == 3
        assert index_chunks(collection, chunks, FakeEmbedder()).skipped == 3
        other = collection_metadata("gemini-embedding-2", 8, "x")
        with pytest.raises(CollectionMismatchError):
            open_collection(client, name, other)
        assert open_collection(client, name, other, rebuild=True).count() == 0
    finally:
        client.delete_collection(name)
