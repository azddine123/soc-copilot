"""Résultats d'une campagne : tableaux, CSV et galerie (cadrage § 6.7), sans aucun appel d'API.

Usage :
    backend/.venv/bin/python scripts/evaluation_report.py --run NOM [--out data/results]

Écrit ``data/results/<NOM>/`` : ``summary.json``, ``summary.md``, ``summary.csv``,
``cases.csv`` ; le résumé inclut le juge par paires. Met aussi à jour
``data/processed/kb_doc_ids.json`` (identifiants de la base de connaissances, pour la validité
des références), lu par l'API.
"""

import argparse
import logging
import sys
from pathlib import Path

from sqlalchemy import select

from src.core.config import get_settings
from src.core.logging import configure_logging
from src.evaluation.aggregate import summarize, write_outputs
from src.evaluation.campaign import attack_catalog, read_kb_ids, score_run, write_kb_ids
from src.evaluation.judge import judge_summary, outcomes
from src.storage.database import get_session_factory
from src.storage.models import EvaluationRun

logger = logging.getLogger("evaluation_report")


def main() -> int:
    """Point d'entrée de la commande."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--run", required=True, help="nom de la campagne")
    parser.add_argument("--out", type=Path, help="dossier de sortie (défaut : data/results)")
    args = parser.parse_args()

    settings = get_settings()
    configure_logging(settings.app.log_level)
    logger.info("Identifiants de la base écrits : %s", write_kb_ids(settings))
    out = (args.out or settings.paths.data_dir / "results") / args.run
    with get_session_factory()() as session:
        run = session.scalars(select(EvaluationRun).where(EvaluationRun.name == args.run)).first()
        if run is None:
            logger.error("Campagne %s introuvable.", args.run)
            return 1
        items = score_run(session, run, attack_catalog(settings), read_kb_ids(settings))
        official = bool((run.config or {}).get("official"))
        judged = outcomes(session, run)
    summary = summarize(items, run_name=args.run, official=official)
    summary["judge"] = judge_summary(judged["main"], judged["swapped"], judged["human"])
    for path in write_outputs(summary, items, out):
        logger.info("Écrit : %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
