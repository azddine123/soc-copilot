"""Qualité de la recherche documentaire sur la vérité terrain Mordor : Recall@k et MRR (D51).

- **Recall@k** : part des techniques attendues retrouvées parmi les **fiches ATT&CK** du top-k.
  Une technique et sa sous-technique se correspondent (``T1003`` ↔ ``T1003.006``), deux
  sous-techniques sœurs non.
- **MRR** : inverse du rang de la première fiche ATT&CK correspondante (0 si aucune).
- **Correspondances Sigma par tag**, rapportées **à part** : extraits Sigma du top-k dont les
  tags ATT&CK (métadonnée ``techniques``) correspondent. La règle qui s'est déclenchée sur le
  cas peut être ramenée par le RAG : c'est un avantage documentaire du mode B, mesuré ici
  (cadrage § 6.2), jamais mêlé au Recall ATT&CK.

Une mesure faite avant l'indexation complète est **provisoire** : elle est écrite à part
(``retrieval_recall.provisional.json``) et n'écrase jamais la mesure définitive, seule admise
par une campagne officielle.
"""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.knowledge.catalog import IndexStatus
from src.rag.retriever import RetrievedChunk

FINAL_FILE = "retrieval_recall.json"
PROVISIONAL_FILE = "retrieval_recall.provisional.json"
_TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


class AttackIncompleteError(RuntimeError):
    """Les fiches ATT&CK ne sont pas toutes indexées : la mesure n'aurait pas de sens."""


@dataclass(frozen=True)
class CaseQuery:
    """Un cas Mordor : ses techniques attendues et sa requête de recherche."""

    source_ref: str
    expected: set[str]
    query: str


def technique_hit(doc_id: str, expected: set[str]) -> bool:
    """Vrai si ``doc_id`` est une technique attendue, sa parente ou l'une de ses enfants."""
    if not _TECHNIQUE.match(doc_id):
        return False
    parent = doc_id.split(".", 1)[0]
    return any(
        doc_id == wanted or parent == wanted or doc_id == wanted.split(".", 1)[0]
        for wanted in expected
    )


def recall_at_k(ranked_doc_ids: list[str], expected: set[str], k: int) -> float:
    """Part des techniques attendues trouvées parmi les fiches ATT&CK du top-k.

    Raises:
        ValueError: aucune technique attendue (le cas est exclu de la moyenne).
    """
    if not expected:
        raise ValueError("Recall@k indéfini : aucune technique attendue.")
    top = ranked_doc_ids[:k]
    found = sum(1 for wanted in expected if any(technique_hit(d, {wanted}) for d in top))
    return found / len(expected)


def reciprocal_rank(ranked_doc_ids: list[str], expected: set[str]) -> float:
    """Inverse du rang de la première fiche ATT&CK correspondante, 0 si aucune."""
    for rank, doc_id in enumerate(ranked_doc_ids, start=1):
        if technique_hit(doc_id, expected):
            return 1.0 / rank
    return 0.0


def sigma_tag_hits(chunks: list[RetrievedChunk], expected: set[str]) -> int:
    """Extraits Sigma du top-k dont un tag ATT&CK correspond à une technique attendue."""
    hits = 0
    for chunk in chunks:
        if chunk.source != "sigma":
            continue
        tags = [t.strip() for t in str(chunk.metadata.get("techniques", "")).split(",")]
        if any(technique_hit(tag, expected) for tag in tags if tag):
            hits += 1
    return hits


def measure(
    queries: list[CaseQuery],
    search: Callable[[str], list[RetrievedChunk]],
    status: IndexStatus,
    *,
    k: int,
    today: str,
) -> dict[str, Any]:
    """Mesure le Recall@k, le MRR et les correspondances Sigma sur les cas donnés.

    Args:
        queries: cas Mordor avec au moins une technique attendue.
        search: recherche (``Retriever.search``), qui renvoie le top-k.
        status: état de l'index au moment de la mesure.
        k: taille du top-k mesuré.
        today: date de la mesure (ISO).

    Raises:
        AttackIncompleteError: les fiches ATT&CK ne sont pas toutes indexées.
    """
    if not status.source_complete("attack"):
        indexed, total = status.coverage.get("attack", [0, 0])
        raise AttackIncompleteError(
            f"ATT&CK incomplet ({indexed} / {total} extraits) : mesure du Recall impossible."
        )
    cases = []
    for item in queries:
        chunks = search(item.query)[:k]
        ranked = [chunk.doc_id for chunk in chunks]
        cases.append(
            {
                "source_ref": item.source_ref,
                "expected": sorted(item.expected),
                "top_k": ranked,
                "recall_at_k": recall_at_k(ranked, item.expected, k),
                "reciprocal_rank": reciprocal_rank(ranked, item.expected),
                "sigma_tag_hits": sigma_tag_hits(chunks, item.expected),
            }
        )
    count = len(cases) or 1
    return {
        "date": today,
        "k": k,
        "kb_version": status.kb_version,
        "coverage": status.coverage,
        "provisional": not status.complete,
        "mean": {
            "cases": len(cases),
            "recall_at_k": sum(c["recall_at_k"] for c in cases) / count,
            "mrr": sum(c["reciprocal_rank"] for c in cases) / count,
            "sigma_tag_hits": sum(c["sigma_tag_hits"] for c in cases) / count,
            "cases_with_sigma_tag_hit": sum(1 for c in cases if c["sigma_tag_hits"]),
        },
        "cases": cases,
    }


def write_measure(result: dict[str, Any], processed_dir: Path) -> Path:
    """Écrit la mesure : provisoire à part, définitive dans ``retrieval_recall.json``."""
    name = PROVISIONAL_FILE if result["provisional"] else FINAL_FILE
    path = processed_dir / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    return path
