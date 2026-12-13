"""Catalogue de la base de connaissances : sa version et la liste des extraits attendus.

Partagé par l'indexeur (``scripts/build_index.py``), l'analyse et l'évaluation : une campagne
officielle fige la version et la couverture de l'index (D33).
"""

from dataclasses import dataclass
from typing import TYPE_CHECKING

from src.core.config import Settings
from src.knowledge.chunker import KnowledgeChunk, chunk_document
from src.knowledge.indexer import coverage
from src.knowledge.loader import (
    CISA_PLAYBOOKS_URL,
    CISA_PLAYBOOKS_VERSION,
    KnowledgeDocument,
    load_attack,
    load_cisa,
    load_sigma,
)

if TYPE_CHECKING:
    from chromadb.api.models.Collection import Collection


def kb_version(settings: Settings) -> str:
    """Version de la base : ``attack-20.1+sigma-r2026-07-01+cisa-2021``."""
    knowledge = settings.knowledge
    return (
        f"attack-{knowledge.attack_version}+sigma-{knowledge.sigma_release}"
        f"+cisa-{CISA_PLAYBOOKS_VERSION}"
    )


def load_documents(settings: Settings) -> list[KnowledgeDocument]:
    """Documents des trois sources, dans l'ordre d'indexation (ATT&CK, CISA, Sigma)."""
    raw = settings.paths.data_dir / "raw"
    knowledge = settings.knowledge
    return [
        *load_attack(
            raw / "attack" / f"enterprise-attack-{knowledge.attack_version}.json",
            malware_ids=frozenset(knowledge.attack_malware),
        ),
        *load_cisa(raw / "playbooks" / "cisa-ir-playbooks-2021.pdf", url=CISA_PLAYBOOKS_URL),
        *load_sigma(
            raw / "sigma" / f"sigma_all_rules-{knowledge.sigma_release}.zip",
            release=str(knowledge.sigma_release),
        ),
    ]


def load_chunks(settings: Settings, documents: list[KnowledgeDocument]) -> list[KnowledgeChunk]:
    """Extraits attendus de ``documents``, avec la version courante de la base."""
    version = kb_version(settings)
    return [
        chunk
        for document in documents
        for chunk in chunk_document(
            document, max_tokens=settings.rag.chunk_max_tokens, kb_version=version
        )
    ]


@dataclass(frozen=True)
class IndexStatus:
    """Version et couverture de l'index (figées dans chaque campagne d'évaluation)."""

    kb_version: str
    coverage: dict[str, list[int]]  # source → [extraits indexés à jour, extraits attendus]

    @property
    def indexed(self) -> int:
        """Extraits indexés, toutes sources."""
        return sum(indexed for indexed, _ in self.coverage.values())

    @property
    def total(self) -> int:
        """Extraits attendus, toutes sources."""
        return sum(total for _, total in self.coverage.values())

    @property
    def complete(self) -> bool:
        """Vrai si chaque source est entièrement indexée."""
        return bool(self.coverage) and all(i == t for i, t in self.coverage.values())

    def source_complete(self, source: str) -> bool:
        """Vrai si la source (``attack``, ``playbook``, ``sigma``) est entièrement indexée."""
        indexed, total = self.coverage.get(source, [0, 1])
        return indexed == total


def index_status(
    collection: "Collection", chunks: list[KnowledgeChunk], version: str
) -> IndexStatus:
    """Couverture de ``collection`` par rapport aux extraits attendus."""
    counts = coverage(collection, chunks)
    return IndexStatus(
        kb_version=version,
        coverage={source: [indexed, total] for source, (indexed, total) in sorted(counts.items())},
    )


def read_index_status(settings: Settings) -> IndexStatus:
    """État de l'index ChromaDB réel (serveur démarré), sans aucun appel d'embeddings."""
    from src.knowledge.indexer import collection_metadata, connect, open_collection

    version = kb_version(settings)
    expected = collection_metadata(
        settings.embeddings.model, settings.embeddings.dimensions, version
    )
    client = connect(settings.chroma.host, settings.chroma.port)
    collection = open_collection(client, settings.chroma.collection, expected)
    return index_status(collection, load_chunks(settings, load_documents(settings)), version)
