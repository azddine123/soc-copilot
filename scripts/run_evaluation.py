"""Campagne d'évaluation reprenable : modes A et B sur les cas d'évaluation (cadrage § 6.6).

Usage :
    backend/.venv/bin/python scripts/run_evaluation.py --run NOM [--resume] [--dev]
        [--corpus mordor,evtx,benign] [--limit N] [--repetitions R]

- Sans ``--resume`` : crée la campagne (configuration figée, file des éléments) puis la lance.
  Une campagne officielle est refusée tant que l'index n'est pas complet (D33) et sans mesure
  définitive du Recall@5 (D51).
- ``--dev`` : campagne de développement (``official = false``), sur l'index partiel, avec
  ``llm.dev_model`` (``--model analysis`` pour un test de fumée sur le modèle d'analyse) ;
  nom par défaut ``dev-AAAAMMJJ``. ``--cases "réf1;réf2"`` limite la campagne à ces cas.
- ``--resume`` : reprend les éléments en attente (après un quota du jour épuisé). La reprise
  est refusée si le protocole a changé (prompt, schéma, paramètres, index…) pour une campagne
  officielle, sauf ``--force`` ; ``--retry-failed`` remet en attente les éléments en échec.

Codes de sortie : 0 campagne terminée, 1 erreur, 3 quota du jour atteint (reprendre demain).
"""

import argparse
import json
import logging
import sys
from datetime import UTC, datetime

from sqlalchemy import select

from src.analysis.case_alert import CaseAlert
from src.analysis.factory import MissingApiKeyError, create_analyzer
from src.core.config import get_settings
from src.core.logging import configure_logging
from src.detection.sigma_engine import CompiledRuleset
from src.evaluation.case_loader import load_eval_case
from src.evaluation.runner import (
    ConfigDriftError,
    IndexIncompleteError,
    RecallNotFinalError,
    check_resume,
    create_run,
    retry_failed,
    run_config,
    run_pending,
)
from src.knowledge.catalog import read_index_status
from src.storage.database import get_session_factory
from src.storage.models import EvalCase, EvaluationRun

logger = logging.getLogger("run_evaluation")
EXIT_QUOTA = 3
CORPORA = ("mordor", "evtx", "benign")


def main() -> int:
    """Point d'entrée de la commande."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--run", help="nom de la campagne (défaut en --dev : dev-AAAAMMJJ)")
    parser.add_argument("--resume", action="store_true", help="reprend une campagne existante")
    parser.add_argument("--dev", action="store_true", help="campagne de développement")
    parser.add_argument("--corpus", default=",".join(CORPORA), help="corpus séparés par virgule")
    parser.add_argument("--limit", type=int, help="nombre maximal de cas")
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument(
        "--model",
        choices=["dev", "analysis"],
        help="modèle d'une campagne --dev (défaut : dev) ; une campagne officielle prend analysis",
    )
    parser.add_argument("--cases", help="source_ref précis, séparés par « ; » (test de fumée)")
    parser.add_argument(
        "--retry-failed", action="store_true", help="remet en attente les éléments en échec"
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="reprend une campagne officielle malgré un protocole modifié (journalisé)",
    )
    args = parser.parse_args()

    settings = get_settings()
    configure_logging(settings.app.log_level)
    name = args.run or (f"dev-{datetime.now(UTC):%Y%m%d}" if args.dev else None)
    if not name:
        logger.error("--run NOM est obligatoire pour une campagne officielle.")
        return 1
    if not args.dev and args.model == "dev":
        logger.error("Une campagne officielle utilise le modèle d'analyse : retirer --model dev.")
        return 1
    corpora = [c.strip() for c in args.corpus.split(",") if c.strip()]
    unknown = sorted(set(corpora) - set(CORPORA))
    if unknown:
        logger.error("Corpus inconnu(s) : %s (%s)", ", ".join(unknown), ", ".join(CORPORA))
        return 1

    factory = get_session_factory()
    with factory() as session:
        existing = session.scalars(select(EvaluationRun).where(EvaluationRun.name == name)).first()
        if existing is not None and not args.resume:
            logger.error("La campagne %s existe déjà : relancer avec --resume.", name)
            return 1
        if existing is None and args.resume:
            logger.error("Campagne %s introuvable.", name)
            return 1
        if existing is not None:
            ignored = [
                flag
                for flag, given in (
                    ("--corpus", args.corpus != ",".join(CORPORA)),
                    ("--limit", args.limit is not None),
                    ("--model", args.model is not None),
                    ("--cases", args.cases is not None),
                    ("--repetitions", args.repetitions != 1),
                )
                if given
            ]
            if ignored:
                logger.warning(
                    "Reprise : %s ignoré(s), la campagne garde sa configuration.", ignored
                )
            stored = existing.config
            current = run_config(
                settings,
                official=bool(stored.get("official")),
                corpora=stored.get("corpora", []),
                repetitions=int(stored.get("repetitions", 1)),
                model=str(stored["models"]["analysis"]),
                index_status=read_index_status(settings),
            )
            try:
                drift = check_resume(stored, current, force=args.force)
            except ConfigDriftError as exc:
                logger.error("%s", exc)
                return 1
            if drift:
                logger.warning("Protocole modifié depuis le début de la campagne : %s", drift)
        if existing is None:
            use_dev = args.dev and args.model != "analysis"
            model = settings.llm.dev_model if use_dev else settings.llm.analysis_model
            refs = [r.strip() for r in args.cases.split(";") if r.strip()] if args.cases else None
            recall_path = settings.paths.data_dir / "processed" / "retrieval_recall.json"
            recall = json.loads(recall_path.read_text()) if recall_path.exists() else None
            try:
                run = create_run(
                    session,
                    name,
                    official=not args.dev,
                    corpora=corpora,
                    repetitions=args.repetitions,
                    model=model,
                    index_status=read_index_status(settings),
                    settings=settings,
                    limit=args.limit,
                    recall=recall,
                    source_refs=refs,
                )
            except (IndexIncompleteError, RecallNotFinalError) as exc:
                logger.error("%s", exc)
                return 1
            session.commit()
            run_id = run.id
        else:
            run_id = existing.id

    try:
        analyzer = create_analyzer(settings, factory)
    except MissingApiKeyError as exc:
        logger.error("%s", exc)
        return 1
    ruleset_path = settings.paths.data_dir / "processed" / "sigma_ruleset.json"
    ruleset = CompiledRuleset.load(ruleset_path) if ruleset_path.exists() else None

    def load_case(case: EvalCase) -> CaseAlert:
        return load_eval_case(case, settings, ruleset, session_factory=factory)

    if args.retry_failed:
        logger.info("%d élément(s) en échec remis en attente", retry_failed(factory, run_id))
    progress = run_pending(factory, run_id, analyzer, load_case=load_case)
    sys.stdout.write(
        f"Campagne {name} : {progress.done} faits, {progress.failed} en échec, "
        f"{progress.pending} en attente\n"
    )
    if progress.stopped_on_errors:
        sys.stdout.write(f"Erreurs en série : --run {name} --resume --retry-failed\n")
    if progress.stopped_on_quota or progress.pending:
        sys.stdout.write(f"Reprendre plus tard : --run {name} --resume\n")
        return EXIT_QUOTA
    return 0


if __name__ == "__main__":
    sys.exit(main())
