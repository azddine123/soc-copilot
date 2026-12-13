"""Graphiques PNG d'une campagne pour le rapport de PFE, sans aucun appel d'API.

Usage :
    backend/.venv/bin/python scripts/export_figures.py --run NOM [--results data/results]

Lit ``data/results/<NOM>/summary.json`` (écrit par ``scripts/evaluation_report.py``) et écrit
les PNG dans ``data/results/<NOM>/figures/``.
"""

import argparse
import json
import logging
import sys
from pathlib import Path

from src.core.config import get_settings
from src.core.logging import configure_logging
from src.evaluation.figures import write_figures

logger = logging.getLogger("export_figures")


def main() -> int:
    """Point d'entrée de la commande."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--run", required=True, help="nom de la campagne")
    parser.add_argument(
        "--results", type=Path, help="dossier des résultats (défaut : data/results)"
    )
    args = parser.parse_args()

    settings = get_settings()
    configure_logging(settings.app.log_level)
    folder = (args.results or settings.paths.data_dir / "results") / args.run
    source = folder / "summary.json"
    if not source.exists():
        logger.error("%s introuvable : lancer d'abord scripts/evaluation_report.py.", source)
        return 1
    summary = json.loads(source.read_text(encoding="utf-8"))
    if not summary.get("run", {}).get("official"):
        logger.warning("Campagne de développement : ces graphiques ne comptent pas (D33).")
    for path in write_figures(summary, folder / "figures"):
        logger.info("Écrit : %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
