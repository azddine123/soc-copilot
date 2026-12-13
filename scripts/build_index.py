"""Construit l'index ChromaDB de la base de connaissances (ATT&CK, CISA, Sigma).

Chargement des sources figées, découpage en extraits, embeddings Gemini et indexation.
Idempotent et reprenable : relancer la commande n'envoie que les extraits absents ou
modifiés. Les extraits ATT&CK passent en premier, puis CISA, puis Sigma : si le quota
journalier s'épuise, la partie la plus utile de la base est déjà indexée.

Usage :
    backend/.venv/bin/python scripts/build_index.py [--rebuild] [--projection] [--limit N]

Par jour, au plus ``embeddings.index_daily_budget`` extraits sont envoyés : le reste du
quota est réservé au développement. ``--status [SOURCE]`` affiche la couverture sans appel.

Codes de sortie : 0 terminé (ou source complète), 1 erreur, 3 incomplet (relancer demain).
Prérequis : ``make sources`` et le serveur ChromaDB démarré (``make up``).
"""

import argparse
import json
import logging
import sys
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any

from src.core.config import get_settings
from src.core.logging import configure_logging
from src.core.tokens import count_tokens
from src.knowledge.catalog import kb_version, load_chunks, load_documents
from src.knowledge.chunker import KnowledgeChunk
from src.knowledge.embeddings import GeminiEmbedder
from src.knowledge.indexer import (
    CollectionMismatchError,
    collection_metadata,
    connect,
    coverage,
    index_chunks,
    open_collection,
)
from src.knowledge.loader import KnowledgeDocument

if TYPE_CHECKING:
    from chromadb.api.models.Collection import Collection

logger = logging.getLogger("build_index")
EXIT_INCOMPLETE = 3  # quota ou budget du jour atteint : relancer demain
_PROJECTION_PAGE = 1000


def _summary(documents: list[KnowledgeDocument], chunks: list[KnowledgeChunk]) -> None:
    doc_counts = Counter(doc.source for doc in documents)
    chunk_counts = Counter(chunk.source for chunk in chunks)
    token_counts: Counter[str] = Counter()
    for chunk in chunks:
        token_counts[chunk.source] += count_tokens(chunk.text)
    logger.info("%-10s %10s %10s %12s", "source", "documents", "extraits", "tokens")
    for source in ("attack", "playbook", "sigma"):
        logger.info(
            "%-10s %10d %10d %12d",
            source,
            doc_counts[source],
            chunk_counts[source],
            token_counts[source],
        )


def write_projection(collection: "Collection", output: Path) -> int:
    """Projection UMAP 2D de tous les extraits indexés, écrite en JSON pour le frontend."""
    import numpy as np  # outils de préparation : chargés seulement pour --projection
    import umap

    ids: list[str] = []
    vectors: list[Any] = []
    metadatas: list[dict[str, Any]] = []
    total = collection.count()
    for offset in range(0, total, _PROJECTION_PAGE):
        page = collection.get(
            include=["embeddings", "metadatas"], limit=_PROJECTION_PAGE, offset=offset
        )
        ids.extend(page["ids"])
        # Tableau numpy possible : pas de « or [] », dont la valeur de vérité serait ambiguë.
        if page["embeddings"] is not None:
            vectors.extend(list(page["embeddings"]))
        metadatas.extend(dict(metadata or {}) for metadata in page["metadatas"] or [])
    if len(ids) < 3:
        logger.error("Projection impossible : %d extraits indexés.", len(ids))
        return 0
    reducer = umap.UMAP(
        n_components=2,
        n_neighbors=min(15, len(ids) - 1),
        min_dist=0.1,
        metric="cosine",
        random_state=42,  # projection reproductible (impose un seul fil d'exécution)
        n_jobs=1,
        compatibility_layout=False,  # comportement par défaut des futures versions d'UMAP
    )
    points = reducer.fit_transform(np.asarray(vectors, dtype=np.float32))
    rows = [
        {
            "chunk_id": chunk_id,
            "doc_id": metadata.get("doc_id", ""),
            "title": metadata.get("title", ""),
            "source": metadata.get("source", ""),
            "tactic": str(metadata.get("tactics", "")).split(",")[0],
            "x": round(float(point[0]), 4),
            "y": round(float(point[1]), 4),
        }
        for chunk_id, metadata, point in zip(ids, metadatas, points, strict=True)
    ]
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
    logger.info("Projection écrite : %s (%d points)", output, len(rows))
    return len(rows)


def main() -> int:
    """Point d'entrée de la commande."""
    parser = argparse.ArgumentParser(description="Construit l'index ChromaDB de la base.")
    parser.add_argument("--rebuild", action="store_true", help="recrée la collection")
    parser.add_argument("--projection", action="store_true", help="écrit la projection UMAP")
    parser.add_argument("--limit", type=int, help="ne considère que les N premiers extraits")
    parser.add_argument(
        "--max-new",
        type=int,
        help="extraits envoyés au plus (défaut : embeddings.index_daily_budget)",
    )
    parser.add_argument(
        "--status",
        nargs="?",
        const="all",
        metavar="SOURCE",
        help="affiche la couverture sans rien indexer ; code 0 si la source est complète",
    )
    args = parser.parse_args()

    settings = get_settings()
    configure_logging(settings.app.log_level)
    version = kb_version(settings)
    documents = load_documents(settings)
    chunks = load_chunks(settings, documents)
    _summary(documents, chunks)
    if args.limit is not None:
        chunks = chunks[: args.limit]

    client = connect(settings.chroma.host, settings.chroma.port)
    expected = collection_metadata(
        settings.embeddings.model, settings.embeddings.dimensions, version
    )
    try:
        collection = open_collection(
            client, settings.chroma.collection, expected, rebuild=args.rebuild
        )
    except CollectionMismatchError as exc:
        logger.error("%s", exc)
        return 1

    if args.status:
        return _status(collection, chunks, args.status)
    if settings.gemini_api_key is None:
        logger.error("GEMINI_API_KEY absente de l'environnement (.env).")
        return 1

    limits = settings.rate_limits.get(settings.embeddings.model)
    max_new = args.max_new if args.max_new is not None else settings.embeddings.index_daily_budget
    with GeminiEmbedder(
        settings.gemini_api_key,
        settings.embeddings.model,
        settings.embeddings.dimensions,
        rpm=(limits.rpm if limits and limits.rpm else 100),
        tpm=(limits.tpm if limits and limits.tpm else 30000),
    ) as embedder:
        report = index_chunks(collection, chunks, embedder, max_new=max_new)
    logger.info(
        "Bilan : %d ajoutés, %d déjà présents, %d en échec, %d reportés ; "
        "%d extraits dans la collection.",
        report.added,
        report.skipped,
        report.failed,
        report.deferred,
        collection.count(),
    )

    if args.projection:
        write_projection(collection, settings.paths.data_dir / "knowledge_base" / "projection.json")
    if report.quota_exhausted or report.deferred:
        reason = "quota journalier atteint" if report.quota_exhausted else "budget du jour atteint"
        logger.warning("Indexation incomplète (%s) : relancer `make index` demain.", reason)
        return EXIT_INCOMPLETE
    return 1 if report.failed else 0


def _status(collection: "Collection", chunks: list[KnowledgeChunk], source: str) -> int:
    """Couverture par source ; 0 si la source demandée (ou toute la base) est complète."""
    counts = coverage(collection, chunks)
    for name, (indexed, total) in sorted(counts.items()):
        logger.info("Couverture %-10s %5d / %5d", name, indexed, total)
    if source != "all" and source not in counts:
        logger.error("Source inconnue : %s (%s)", source, ", ".join(sorted(counts)))
        return 1
    selected = counts.values() if source == "all" else [counts[source]]
    return 0 if all(indexed == total for indexed, total in selected) else EXIT_INCOMPLETE


if __name__ == "__main__":
    sys.exit(main())
