"""Recherche dense dans ChromaDB et mise en forme du contexte documentaire (§ 5.6, D38).

- top-k (``rag.top_k``, 5 au plus), avec au plus ``rag.max_chunks_per_doc`` extraits par
  document, pour que les k extraits ne viennent pas tous de la même fiche ;
- score de similarité ``1 - distance / 2`` : la distance de Chroma est la L2 au carré sur des
  vecteurs normés, soit ``2 - 2·cos`` (même classement qu'en cosinus) ;
- contexte borné en tokens : on s'arrête avant le premier extrait qui dépasserait le budget.
"""

from dataclasses import dataclass, field
from typing import Any, Protocol

from src.core.tokens import count_tokens, truncate_to_tokens

CANDIDATES_PER_RESULT = 4  # Chroma renvoie k × 4 candidats, filtrés ensuite par document
# Titre de l'en-tête « [doc_id] titre (source) » borné : avec un UUID Sigma, l'en-tête tient
# en 48 tokens (+ 2 de séparateur), et rag_context = top_k × (300 + 50) garantit les k extraits.
HEADER_TITLE_MAX_TOKENS = 18


class QueryEmbedderLike(Protocol):
    """Ce que le retriever attend d'un client d'embeddings de requêtes."""

    def embed_query(self, text: str) -> list[float]:
        """Vecteur ``RETRIEVAL_QUERY`` de ``text``."""
        ...


class CollectionLike(Protocol):
    """Sous-ensemble de ``chromadb.Collection`` utilisé ici."""

    def query(self, **kwargs: Any) -> Any:  # noqa: ANN401 — résultat typé par chromadb
        """Recherche des plus proches voisins."""
        ...


@dataclass(frozen=True)
class RetrievedChunk:
    """Un extrait du top-k, avec son rang (à partir de 1) et son score de similarité."""

    rank: int
    chunk_id: str
    doc_id: str
    source: str
    title: str
    text: str
    score: float
    metadata: dict[str, Any] = field(default_factory=dict)  # dont ``techniques`` (Sigma)


class Retriever:
    """Top-k de la base de connaissances pour une requête textuelle."""

    def __init__(
        self,
        collection: CollectionLike,
        embedder: QueryEmbedderLike,
        *,
        k: int,
        max_per_doc: int,
    ) -> None:
        self._collection = collection
        self._embedder = embedder
        self.k = k
        self.max_per_doc = max_per_doc
        # Coût de l'embedding de la dernière requête (0 et True si servi par le cache).
        self.last_embedding_tokens = 0
        self.last_embedding_from_cache = False

    def search(self, query: str, *, k: int | None = None) -> list[RetrievedChunk]:
        """Les ``k`` meilleurs extraits, au plus ``max_per_doc`` par document.

        ``k = None`` garde la valeur du constructeur (analyse) ; les questions de suivi en
        demandent moins.
        """
        k = k or self.k
        self.last_embedding_tokens, self.last_embedding_from_cache = 0, False
        if not query.strip():  # rien à chercher : l'API refuserait un texte vide
            return []
        vector = self._embedder.embed_query(query)
        self.last_embedding_tokens = int(getattr(self._embedder, "last_tokens", 0))
        self.last_embedding_from_cache = bool(getattr(self._embedder, "last_from_cache", False))
        result = self._collection.query(
            query_embeddings=[vector],
            n_results=k * CANDIDATES_PER_RESULT,
            include=["documents", "metadatas", "distances"],
        )
        ids = result["ids"][0]
        distances = result["distances"][0]
        documents = result["documents"][0]
        metadatas = result["metadatas"][0]

        chunks: list[RetrievedChunk] = []
        per_doc: dict[str, int] = {}
        for chunk_id, distance, text, metadata in zip(
            ids, distances, documents, metadatas, strict=True
        ):
            meta = dict(metadata or {})
            doc_id = str(meta.get("doc_id") or chunk_id.split("#", 1)[0])
            if per_doc.get(doc_id, 0) >= self.max_per_doc:
                continue
            per_doc[doc_id] = per_doc.get(doc_id, 0) + 1
            chunks.append(
                RetrievedChunk(
                    rank=len(chunks) + 1,
                    chunk_id=chunk_id,
                    doc_id=doc_id,
                    source=str(meta.get("source", "")),
                    title=str(meta.get("title", "")),
                    text=text or "",
                    score=1.0 - float(distance) / 2.0,
                    metadata=meta,
                )
            )
            if len(chunks) == k:
                break
        return chunks


def format_context(chunks: list[RetrievedChunk], *, max_tokens: int) -> tuple[str, int, int]:
    """Bloc ``[CONTEXTE RAG]`` : un paragraphe ``[doc_id] titre (source)`` par extrait.

    Returns:
        Le texte, ses tokens, et le nombre d'extraits retenus (les premiers du classement ;
        on s'arrête avant de dépasser ``max_tokens``).
    """
    blocks: list[str] = []
    for chunk in chunks:
        title = truncate_to_tokens(chunk.title, HEADER_TITLE_MAX_TOKENS)
        block = f"[{chunk.doc_id}] {title} ({chunk.source})\n{chunk.text}"
        if count_tokens("\n\n".join([*blocks, block])) > max_tokens:
            break
        blocks.append(block)
    text = "\n\n".join(blocks)
    return text, count_tokens(text), len(blocks)
