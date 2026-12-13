"""Catalogue de la base : version et extraits attendus (partagés par l'indexeur et l'analyse)."""

from src.core.config import get_settings
from src.knowledge.catalog import kb_version


def test_kb_version_names_the_frozen_sources():
    assert kb_version(get_settings()) == "attack-20.1+sigma-r2026-07-01+cisa-2021"


def test_index_status_counts_indexed_chunks_per_source():
    from src.knowledge.catalog import IndexStatus, index_status
    from tests.test_indexer import FakeCollection, _chunk

    chunks = [_chunk(0), _chunk(1), _chunk(2)]
    collection = FakeCollection("kb", {})
    collection.upsert([chunks[0].chunk_id], [[0.0]], [chunks[0].text], [dict(chunks[0].metadata)])
    status = index_status(collection, chunks, "v1")
    assert status == IndexStatus(kb_version="v1", coverage={chunks[0].source: [1, 3]})
    assert not status.complete
