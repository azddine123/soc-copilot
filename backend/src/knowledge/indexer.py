"""Indexation des extraits dans ChromaDB : idempotente, reprenable et versionnée.

- **Reprise** : un extrait dont l'identifiant existe déjà avec la même empreinte
  (``content_hash``) est sauté ; les autres sont envoyés par lots, et chaque lot est écrit
  dès qu'il est calculé. Une coupure ou un quota atteint ne perd donc que le lot en cours.
- **Version** : la collection porte le modèle d'embeddings, la dimension et la version de la
  base. Si elles diffèrent de la configuration, l'ouverture échoue et demande ``--rebuild``
  plutôt que de mélanger des vecteurs incompatibles.
"""

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from src.knowledge.chunker import KnowledgeChunk
from src.knowledge.embeddings import EmbeddingError, EmbeddingQuotaExhaustedError, TaskType

if TYPE_CHECKING:
    from chromadb.api import ClientAPI
    from chromadb.api.models.Collection import Collection

logger = logging.getLogger(__name__)

INDEX_BATCH_SIZE = 100  # textes par appel d'embeddings (limite de batchEmbedContents)
_GET_PAGE_SIZE = 500  # identifiants par lecture des empreintes existantes


class Embedder(Protocol):
    """Ce que l'indexeur attend d'un client d'embeddings."""

    def embed(self, texts: list[str], task_type: TaskType) -> list[list[float]]:
        """Vecteurs de ``texts``, dans le même ordre."""
        ...


class CollectionMismatchError(RuntimeError):
    """La collection existante a été construite avec un autre modèle, dimension ou version."""


@dataclass
class IndexReport:
    """Bilan d'une indexation."""

    added: int = 0
    skipped: int = 0
    failed: int = 0
    deferred: int = 0  # laissés pour le lendemain (budget quotidien atteint)
    quota_exhausted: bool = False

    @property
    def complete(self) -> bool:
        """Vrai si tous les extraits demandés sont dans la collection."""
        return not (self.failed or self.deferred or self.quota_exhausted)


def connect(host: str, port: int) -> "ClientAPI":
    """Client HTTP ChromaDB, télémétrie anonyme désactivée (rien ne sort de la machine)."""
    import chromadb  # import local : le module reste testable sans serveur

    return chromadb.HttpClient(
        host=host, port=port, settings=chromadb.Settings(anonymized_telemetry=False)
    )


def collection_metadata(model: str, dimensions: int, kb_version: str) -> dict[str, str | int]:
    """Métadonnées qui identifient le contenu d'une collection."""
    return {"embedding_model": model, "dimensions": dimensions, "kb_version": kb_version}


def open_collection(
    client: "ClientAPI",
    name: str,
    expected_meta: dict[str, str | int],
    *,
    rebuild: bool = False,
) -> "Collection":
    """Ouvre (ou crée) la collection ; refuse une collection construite autrement.

    Args:
        client: client ChromaDB (``chromadb.HttpClient``).
        name: nom de la collection.
        expected_meta: résultat de ``collection_metadata`` pour la configuration actuelle.
        rebuild: supprime d'abord la collection existante.

    Raises:
        CollectionMismatchError: métadonnées différentes et ``rebuild`` à faux.
    """
    exists = name in {collection.name for collection in client.list_collections()}
    if exists and rebuild:
        logger.info("Collection %s supprimée (--rebuild)", name)
        client.delete_collection(name)
        exists = False
    if not exists:
        return client.create_collection(name, metadata=dict(expected_meta))
    collection = client.get_collection(name)
    current = collection.metadata or {}
    differences = {
        key: (current.get(key), value)
        for key, value in expected_meta.items()
        if current.get(key) != value
    }
    if differences:
        details = ", ".join(f"{key} : {old!r} → {new!r}" for key, (old, new) in differences.items())
        raise CollectionMismatchError(
            f"La collection {name} ne correspond pas à la configuration ({details}). "
            "Relancer avec --rebuild pour la reconstruire."
        )
    return collection


def _existing_hashes(collection: "Collection", ids: list[str]) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for start in range(0, len(ids), _GET_PAGE_SIZE):
        page = collection.get(ids=ids[start : start + _GET_PAGE_SIZE], include=["metadatas"])
        for chunk_id, metadata in zip(page["ids"], page["metadatas"] or [], strict=True):
            hashes[chunk_id] = str((metadata or {}).get("content_hash", ""))
    return hashes


def coverage(collection: "Collection", chunks: list[KnowledgeChunk]) -> dict[str, tuple[int, int]]:
    """Par source : (extraits indexés à jour, extraits attendus)."""
    existing = _existing_hashes(collection, [chunk.chunk_id for chunk in chunks])
    counts: dict[str, list[int]] = {}
    for chunk in chunks:
        indexed, total = counts.setdefault(chunk.source, [0, 0])
        current = existing.get(chunk.chunk_id) == chunk.metadata["content_hash"]
        counts[chunk.source] = [indexed + int(current), total + 1]
    return {source: (values[0], values[1]) for source, values in counts.items()}


def index_chunks(
    collection: "Collection",
    chunks: list[KnowledgeChunk],
    embedder: Embedder,
    *,
    batch_size: int = INDEX_BATCH_SIZE,
    max_new: int | None = None,
) -> IndexReport:
    """Ajoute à ``collection`` les extraits absents ou modifiés, lot par lot.

    Un quota journalier atteint arrête l'indexation proprement (``quota_exhausted``) : les
    extraits restants sont comptés en échec et seront repris au prochain lancement. Les
    autres erreurs d'embeddings font échouer le lot concerné seulement.

    ``max_new`` plafonne le nombre d'extraits envoyés (budget quotidien, qui laisse une
    réserve de quota au développement) ; les suivants sont comptés dans ``deferred``.
    """
    report = IndexReport()
    existing = _existing_hashes(collection, [chunk.chunk_id for chunk in chunks])
    pending = [
        chunk for chunk in chunks if existing.get(chunk.chunk_id) != chunk.metadata["content_hash"]
    ]
    report.skipped = len(chunks) - len(pending)
    if max_new is not None and len(pending) > max_new:
        report.deferred = len(pending) - max_new
        pending = pending[:max_new]
    for start in range(0, len(pending), batch_size):
        batch = pending[start : start + batch_size]
        try:
            vectors = embedder.embed([chunk.text for chunk in batch], "RETRIEVAL_DOCUMENT")
        except EmbeddingQuotaExhaustedError as exc:
            report.failed += len(pending) - start
            report.quota_exhausted = True
            logger.warning("%s", exc)
            break
        except EmbeddingError as exc:
            report.failed += len(batch)
            logger.error("Lot de %d extraits ignoré : %s", len(batch), exc)
            continue
        collection.upsert(
            ids=[chunk.chunk_id for chunk in batch],
            embeddings=vectors,
            documents=[chunk.text for chunk in batch],
            metadatas=[dict(chunk.metadata) for chunk in batch],
        )
        report.added += len(batch)
        logger.info("Indexés : %d / %d extraits à ajouter", report.added, len(pending))
    return report
