"""File reprenable du juge par paires (cadrage § 6.4 et § 6.6).

Usage :
    backend/.venv/bin/python scripts/run_judge.py --run NOM [--limit N] [--prepare-only]

- Crée les jugements qui manquent : l'échantillon stratifié (60 cas) d'une campagne officielle,
  ou tous les cas jugeables d'une campagne de développement ; 10 paires inversées ; 20 paires
  pour la calibration humaine (jugées dans Argos, page Évaluation).
- Juge les paires en attente, dans la limite du quota journalier (``rate_limits`` du juge,
  moins les appels des dernières 24 h) et de ``--limit``.

Codes de sortie : 0 file vide, 1 erreur, 3 quota du jour atteint (reprendre demain).
"""

import argparse
import logging
import sys

from sqlalchemy import select

from src.core.config import get_settings
from src.core.logging import configure_logging
from src.evaluation.campaign import attack_catalog
from src.evaluation.judge import (
    JudgeTask,
    SampleCase,
    judge_calls_last_day,
    judge_sample,
    pair_messages,
    parse_verdict,
    prepare_judgments,
    run_queue,
)
from src.llm.cache import CallCache
from src.llm.gemini_client import GeminiJudgeClient
from src.llm.prompts import JUDGE_SCHEMA
from src.storage.database import get_session_factory
from src.storage.models import EvalCase, EvaluationRun, JudgeSource, JudgeStatus, Judgment

logger = logging.getLogger("run_judge")
EXIT_QUOTA = 3


def main() -> int:
    """Point d'entrée de la commande."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--run", required=True, help="nom de la campagne")
    parser.add_argument("--limit", type=int, help="nombre maximal d'appels pour ce lancement")
    parser.add_argument("--prepare-only", action="store_true", help="crée la file sans juger")
    args = parser.parse_args()

    settings = get_settings()
    configure_logging(settings.app.log_level)
    factory = get_session_factory()
    with factory() as session:
        run = session.scalars(select(EvaluationRun).where(EvaluationRun.name == args.run)).first()
        if run is None:
            logger.error("Campagne %s introuvable.", args.run)
            return 1
        sample = None
        if (run.config or {}).get("official"):
            cases = [
                SampleCase(c.source_ref, c.corpus.value, c.expected_techniques, c.expected_tactics)
                for c in session.scalars(select(EvalCase))
            ]
            sample = judge_sample(cases)
        logger.info("Jugements créés : %d", prepare_judgments(session, run, sample=sample))
        pending = session.execute(
            select(Judgment.id, EvalCase.source_ref)
            .join(EvalCase, EvalCase.id == Judgment.case_id)
            .where(
                Judgment.run_id == run.id,
                Judgment.source == JudgeSource.LLM,
                Judgment.status == JudgeStatus.PENDING,
            )
            .order_by(Judgment.reversed, EvalCase.source_ref)
        ).all()
        used = judge_calls_last_day(session)
    tasks = [JudgeTask(judgment_id=jid, source_ref=ref) for jid, ref in pending]
    rpd = settings.rate_limits[settings.judge.model].rpd or 20
    budget = max(0, rpd - used)
    if args.limit is not None:
        budget = min(budget, args.limit)
    logger.info("En attente : %d ; appels permis aujourd'hui : %d", len(tasks), budget)
    if args.prepare_only or not tasks:
        return 0
    if settings.gemini_api_key is None:
        logger.error("GEMINI_API_KEY manquante.")
        return 1

    limit = settings.rate_limits[settings.judge.model]
    client = GeminiJudgeClient(
        settings.gemini_api_key,
        settings.judge.model,
        temperature=settings.judge.temperature,
        cache=CallCache(factory),
        rpm=limit.rpm or 5,
    )
    catalog = attack_catalog(settings)

    def call(task: JudgeTask) -> tuple[object, object]:
        with factory() as session:
            judgment = session.get(Judgment, task.judgment_id)
            messages = pair_messages(session, judgment, catalog)
        response = client.generate(messages, JUDGE_SCHEMA)
        return parse_verdict(response.content), response.call_id

    def save(task: JudgeTask, result: tuple[object, object]) -> None:
        verdict, call_id = result
        with factory() as session:
            judgment = session.get(Judgment, task.judgment_id)
            judgment.scores = {"x": verdict.x.model_dump(), "y": verdict.y.model_dump()}
            judgment.preference = verdict.preference
            judgment.justification = verdict.justification
            judgment.llm_call_id = call_id
            judgment.status = JudgeStatus.DONE
            judgment.error = None
            session.commit()
        logger.info("Jugé : %s (préférence %s)", task.source_ref, verdict.preference)

    def on_error(task: JudgeTask, exc: Exception) -> None:
        logger.warning("Jugement en échec : %s (%s)", task.source_ref, exc)
        with factory() as session:
            judgment = session.get(Judgment, task.judgment_id)
            judgment.status = JudgeStatus.FAILED
            judgment.error = f"{type(exc).__name__} : {exc}"[:2000]
            session.commit()

    try:
        progress = run_queue(tasks, call, save, budget=budget, on_error=on_error)
    finally:
        client.close()
    logger.info("Bilan : %s", progress)
    return EXIT_QUOTA if progress["stopped_on_quota"] else 0


if __name__ == "__main__":
    sys.exit(main())
