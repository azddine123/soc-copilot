"""Convertit les règles Sigma Windows de la release figée en SQL (sigma_ruleset.json).

Usage : backend/.venv/bin/python scripts/build_sigma_ruleset.py
Prérequis : `make sources` (archive data/raw/sigma/sigma_all_rules-<release>.zip).
"""

import logging
import sys

from src.core.config import get_settings
from src.core.logging import configure_logging
from src.detection.sigma_compiler import compile_rules
from src.detection.sigma_rules import read_windows_rules

logger = logging.getLogger("build_sigma_ruleset")


def main() -> int:
    """Lit l'archive Sigma, garde rules/windows/ (statuts utilisables) et écrit le JSON."""
    settings = get_settings()
    configure_logging(settings.app.log_level)
    release = settings.knowledge.sigma_release
    archive_path = settings.paths.data_dir / "raw" / "sigma" / f"sigma_all_rules-{release}.zip"
    if not archive_path.exists():
        logger.error("Archive Sigma absente : %s (lancer `make sources`).", archive_path)
        return 1

    selected = [(rule.path, rule.text) for rule in read_windows_rules(archive_path)]
    logger.info("%d règles Windows retenues, conversion en cours…", len(selected))

    ruleset = compile_rules(selected, release=release)
    output = settings.paths.data_dir / "processed" / "sigma_ruleset.json"
    ruleset.save(output)
    logger.info("Écrit : %s", output)
    for key, value in sorted(ruleset.stats.items()):
        logger.info("  %-45s %d", key, value)
    return 0


if __name__ == "__main__":
    sys.exit(main())
