"""Assemblage de l'analyseur réel : Groq, cache PostgreSQL, ChromaDB et embeddings Gemini.

Partagé par ``scripts/analyze_case.py``, le runner d'évaluation et, plus tard, l'API.
"""

from collections.abc import Callable

from sqlalchemy.orm import Session

from src.analysis.analyzer import Analyzer
from src.core.config import Settings
from src.knowledge.catalog import kb_version
from src.knowledge.embeddings import GeminiEmbedder
from src.knowledge.indexer import collection_metadata, connect, open_collection
from src.llm.cache import CallCache
from src.llm.groq_client import GroqClient
from src.llm.query_embedder import QueryEmbedder
from src.rag.retriever import Retriever


class MissingApiKeyError(RuntimeError):
    """Une clé d'API nécessaire est absente de l'environnement (.env)."""


def create_retriever(settings: Settings, cache: CallCache) -> Retriever:
    """Retriever sur la collection ChromaDB ; refuse un index construit autrement."""
    if settings.gemini_api_key is None:
        raise MissingApiKeyError("GEMINI_API_KEY absente de l'environnement (.env).")
    limits = settings.rate_limits.get(settings.embeddings.model)
    embedder = GeminiEmbedder(
        settings.gemini_api_key,
        settings.embeddings.model,
        settings.embeddings.dimensions,
        rpm=(limits.rpm if limits and limits.rpm else 100),
        tpm=(limits.tpm if limits and limits.tpm else 30000),
    )
    expected = collection_metadata(
        settings.embeddings.model, settings.embeddings.dimensions, kb_version(settings)
    )
    client = connect(settings.chroma.host, settings.chroma.port)
    collection = open_collection(client, settings.chroma.collection, expected)
    return Retriever(
        collection,
        QueryEmbedder(embedder, cache),
        k=settings.rag.top_k,
        max_per_doc=settings.rag.max_chunks_per_doc,
    )


def create_analyzer(
    settings: Settings,
    session_factory: Callable[[], Session],
    *,
    with_rag: bool = True,
    on_wait: Callable[[str, float], None] | None = None,
) -> Analyzer:
    """Analyseur prêt à l'emploi ; ``with_rag=False`` évite ChromaDB et Gemini (mode A seul).

    ``on_wait`` reçoit chaque attente de quota Groq (modèle, secondes) ; l'API y branche
    ``wait_notice.notify``.
    """
    if settings.groq_api_key is None:
        raise MissingApiKeyError("GROQ_API_KEY absente de l'environnement (.env).")
    cache = CallCache(session_factory)
    llm = GroqClient(
        settings.groq_api_key,
        rate_limits=settings.rate_limits,
        cache=cache,
        pricing=settings.pricing_usd_per_million,
        timeout=settings.llm.timeout_seconds,
        max_attempts=max(1, settings.llm.max_retries),
        on_wait=on_wait,
    )
    retriever = create_retriever(settings, cache) if with_rag else None
    return Analyzer(settings, llm, retriever, session_factory)
