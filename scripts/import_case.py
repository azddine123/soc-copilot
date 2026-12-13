"""Importe un cas depuis la ligne de commande et montre ce que le LLM recevra.

Usage :
    backend/.venv/bin/python scripts/import_case.py FICHIER [FICHIER…] [--persist selected]
        [--no-db]

Affiche le résumé du cas, les détections Sigma (titres visibles par l'analyste, jamais
envoyés au LLM), puis les lignes sélectionnées et leur coût en tokens.
"""

import argparse
import json
import logging
import sys
from pathlib import Path

from src.core.config import get_settings
from src.core.logging import configure_logging
from src.detection.sigma_engine import CompiledRuleset
from src.ingestion.parsers import IngestionError, parse_file
from src.pipeline.case_import import prepare_case
from src.storage.database import get_session_factory
from src.storage.models import CaseOrigin
from src.storage.repository import save_case

logger = logging.getLogger("import_case")


def main() -> int:
    """Point d'entrée de la commande."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--persist", choices=["all", "selected"], default="all")
    parser.add_argument("--no-db", action="store_true", help="ne rien écrire en base")
    args = parser.parse_args()

    settings = get_settings()
    configure_logging(settings.app.log_level)
    ruleset_path = settings.paths.data_dir / "processed" / "sigma_ruleset.json"
    ruleset = CompiledRuleset.load(ruleset_path) if ruleset_path.exists() else None
    if ruleset is None:
        logger.warning("Pas de règles Sigma (%s) : lancer `make ruleset`.", ruleset_path)

    try:
        sources = [
            source
            for path in args.files
            for source in parse_file(path.name, path.read_bytes(), settings.ingestion)
        ]
        prepared = prepare_case(sources, ruleset, settings)
    except IngestionError as exc:
        logger.error("Import refusé : %s", exc)
        return 1

    selection = prepared.selection
    out = sys.stdout
    out.write(f"Événements : {len(prepared.events)} · détections : {len(prepared.detections)}\n")
    out.write(json.dumps(selection.summary, ensure_ascii=False, indent=1) + "\n")
    out.write("\nDétections (visibles par l'analyste, jamais envoyées au LLM) :\n")
    for d in prepared.detections:
        out.write(f"  [{d.level:>13}] {d.title} — {len(d.event_refs)} événement(s)\n")
    budget = settings.token_budget.case_alert
    out.write(f"\nEnvoyé au LLM : {len(selection.selected)} événements, ")
    out.write(f"{selection.tokens} / {budget} tokens\n")
    for line in selection.lines:
        out.write(f"  {line[:220]}\n")

    if not args.no_db:
        with get_session_factory()() as session:
            title = ", ".join(path.name for path in args.files)
            case_id = save_case(
                session, prepared, title=title, origin=CaseOrigin.UI, persist=args.persist
            )
            session.commit()
        out.write(f"\nCas enregistré : {case_id}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
