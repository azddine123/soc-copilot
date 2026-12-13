"""Mesure du Recall@k et du MRR de la recherche sur la vérité terrain Mordor (D51).

Usage :
    backend/.venv/bin/python scripts/measure_retrieval.py [--k 5]

Pour chaque cas Mordor avec au moins une technique attendue : préparation du cas, requête
construite comme en mode B (``build_query``), recherche, puis comparaison du top-k aux
techniques attendues. Les correspondances Sigma par tag sont comptées à part.

- ATT&CK incomplet : arrêt avec le code 3 (rien n'est écrit).
- Index partiel : mesure **provisoire**, écrite dans ``retrieval_recall.provisional.json``.
- Index complet : mesure **définitive**, dans ``retrieval_recall.json``, exigée par une
  campagne officielle (même ``kb_version`` et même couverture).

Les embeddings des requêtes passent par le cache : remesurer sur l'index complet ne coûte
aucun appel Gemini pour les requêtes déjà vues. L'anonymisation n'est pas appliquée ici
(elle est désactivée pour l'évaluation, D12).
"""

import argparse
import logging
import sys
from datetime import UTC, datetime

from sqlalchemy import select

from src.analysis.factory import MissingApiKeyError, create_retriever
from src.core.config import get_settings
from src.core.logging import configure_logging
from src.detection.sigma_engine import CompiledRuleset
from src.evaluation.case_loader import load_eval_case
from src.evaluation.retrieval_metrics import (
    AttackIncompleteError,
    CaseQuery,
    measure,
    write_measure,
)
from src.knowledge.catalog import read_index_status
from src.knowledge.embeddings import EmbeddingQuotaExhaustedError
from src.llm.cache import CallCache
from src.rag.query import build_query
from src.storage.database import get_session_factory
from src.storage.models import EvalCase, EvalCorpus

logger = logging.getLogger("measure_retrieval")
EXIT_INCOMPLETE = 3


def main() -> int:
    """Point d'entrée de la commande."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--k", type=int, default=5, choices=range(1, 6), metavar="{1..5}")
    args = parser.parse_args()

    settings = get_settings()
    configure_logging(settings.app.log_level)
    status = read_index_status(settings)
    if not status.source_complete("attack"):
        indexed, total = status.coverage.get("attack", [0, 0])
        logger.error("ATT&CK incomplet (%d / %d extraits) : mesure impossible.", indexed, total)
        return EXIT_INCOMPLETE

    factory = get_session_factory()
    with factory() as session:
        cases = session.scalars(
            select(EvalCase)
            .where(EvalCase.corpus == EvalCorpus.MORDOR)
            .order_by(EvalCase.source_ref)
        ).all()
    ruleset_path = settings.paths.data_dir / "processed" / "sigma_ruleset.json"
    ruleset = CompiledRuleset.load(ruleset_path) if ruleset_path.exists() else None
    queries = []
    for case in cases:
        if not case.expected_techniques:
            continue
        alert = load_eval_case(case, settings, ruleset, session_factory=None)
        query = build_query(alert.view.lines, max_tokens=settings.rag.query_max_tokens)
        queries.append(CaseQuery(case.source_ref, set(case.expected_techniques), query))
    logger.info("%d cas Mordor avec techniques attendues", len(queries))

    try:
        retriever = create_retriever(settings, CallCache(factory))
    except MissingApiKeyError as exc:
        logger.error("%s", exc)
        return 1
    retriever.k = args.k
    try:
        result = measure(
            queries, retriever.search, status, k=args.k, today=datetime.now(UTC).date().isoformat()
        )
    except AttackIncompleteError as exc:
        logger.error("%s", exc)
        return EXIT_INCOMPLETE
    except EmbeddingQuotaExhaustedError as exc:
        logger.error("Quota Gemini du jour atteint (%s) : relancer demain.", exc)
        return EXIT_INCOMPLETE
    path = write_measure(result, settings.paths.data_dir / "processed")
    mean = result["mean"]
    kind = "provisoire" if result["provisional"] else "définitif"
    sys.stdout.write(
        f"Recall@{args.k} ATT&CK ({kind}) : {mean['recall_at_k']:.3f} · MRR {mean['mrr']:.3f} · "
        f"Sigma par tag : {mean['sigma_tag_hits']:.2f} extrait(s) par cas, "
        f"{mean['cases_with_sigma_tag_hit']} / {mean['cases']} cas — {path}\n"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
