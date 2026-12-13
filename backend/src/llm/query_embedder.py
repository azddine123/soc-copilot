"""Embeddings des requêtes de recherche (``RETRIEVAL_QUERY``), avec le cache strict (D49).

Les requêtes puisent dans le même quota journalier Gemini que l'indexation : une requête déjà
vue est servie par ``llm_calls`` (purpose ``embedding``) et ne coûte rien.
"""

import json
from typing import Protocol

from src.core.tokens import count_tokens
from src.knowledge.embeddings import EmbeddingError, TaskType
from src.llm.cache import CallCache, LLMResponse, cache_key

PROVIDER = "gemini"
TASK_TYPE: TaskType = "RETRIEVAL_QUERY"


class DocumentEmbedder(Protocol):
    """Sous-ensemble de ``GeminiEmbedder`` utilisé ici."""

    model: str
    dimensions: int

    def embed(self, texts: list[str], task_type: TaskType) -> list[list[float]]:
        """Vecteurs de ``texts``, dans le même ordre."""
        ...


class QueryEmbedder:
    """Vecteur d'une requête, servi par le cache s'il a déjà été calculé."""

    def __init__(self, embedder: DocumentEmbedder, cache: CallCache) -> None:
        self._embedder = embedder
        self._cache = cache
        self.last_from_cache = False
        self.last_tokens = 0  # tokens estimés réellement envoyés (0 si servi par le cache)

    def _key(self, text: str) -> str:
        params = {"dimensions": self._embedder.dimensions, "task_type": TASK_TYPE}
        messages = [{"role": "user", "content": text}]
        return cache_key(PROVIDER, self._embedder.model, params, messages, None, 0, 0)

    def embed_query(self, text: str) -> list[float]:
        """Vecteur ``RETRIEVAL_QUERY`` de ``text``."""
        key = self._key(text)
        cached = self._cache.get(key)
        if cached is not None:
            self.last_from_cache, self.last_tokens = True, 0
            return [float(value) for value in json.loads(cached.content)]
        tokens = count_tokens(text)
        request = {
            "provider": PROVIDER,
            "model": self._embedder.model,
            "task_type": TASK_TYPE,
            "dimensions": self._embedder.dimensions,
            "text": text,
        }
        try:
            vector = self._embedder.embed([text], TASK_TYPE)[0]
        except EmbeddingError as exc:  # journalisé comme tout appel (§ 5.14), puis remonté
            self._cache.log_error(key, "embedding", request, error=str(exc))
            raise
        response = LLMResponse(
            content=json.dumps(vector), finish_reason="stop", prompt_tokens=tokens
        )
        self._cache.put(key, "embedding", request, response)
        self.last_from_cache, self.last_tokens = False, tokens
        return vector
