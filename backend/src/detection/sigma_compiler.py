"""Conversion des règles Sigma en requêtes SQLite avec pySigma (outil de préparation).

Utilisé par ``scripts/build_sigma_ruleset.py`` et par les tests ; jamais au runtime du
backend, qui n'exécute que le SQL produit (voir ``sigma_engine``).

Chaque règle est convertie avec deux pipelines, comme le fait l'outil Zircolite :

- **Sysmon** : ``process_creation`` devient l'événement Sysmon 1, etc. ;
- **audit Windows** : ``process_creation`` devient l'événement Security 4688, avec le
  renommage des champs (``Image`` → ``NewProcessName``…).

Les deux sont combinés au pipeline des sources de logs Windows, qui ajoute le canal attendu.
"""

import logging
from collections import Counter
from collections.abc import Callable, Iterable

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_audit_pipeline, windows_logsource_pipeline
from sigma.processing.pipeline import ProcessingPipeline

from src.detection.sigma_engine import CompiledRule, CompiledRuleset

logger = logging.getLogger(__name__)

_PIPELINES: dict[str, Callable[[], ProcessingPipeline]] = {
    "sysmon": lambda: sysmon_pipeline() + windows_logsource_pipeline(),
    "audit": lambda: windows_audit_pipeline() + windows_logsource_pipeline(),
}


def compile_rules(rule_yamls: Iterable[tuple[str, str]], *, release: str) -> CompiledRuleset:
    """Convertit des règles Sigma (YAML) en requêtes SQLite.

    Args:
        rule_yamls: couples (chemin, texte YAML) des règles.
        release: release SigmaHQ d'origine, enregistrée avec le résultat.

    Returns:
        Les règles converties par au moins un pipeline, et des statistiques
        (règles lues, converties, échecs par cause).
    """
    stats: Counter[str] = Counter()
    rules: list[CompiledRule] = []
    for path, text in rule_yamls:
        stats["read"] += 1
        queries: list[str] = []
        rule = None
        for name, make_pipeline in _PIPELINES.items():
            try:
                # Relecture à chaque pipeline : la conversion transforme la règle sur place.
                collection = SigmaCollection.from_yaml(text)
                rule = collection.rules[0]
                for query in sqliteBackend(make_pipeline()).convert(collection):
                    if query not in queries:
                        queries.append(query)
            except (SigmaError, ValueError, KeyError, IndexError, TypeError) as exc:
                stats[f"skipped_{name}:{type(exc).__name__}"] += 1
                logger.debug("%s non convertie (%s) : %s", path, name, exc)
        if not queries or rule is None:
            stats["failed"] += 1
            continue
        stats["compiled"] += 1
        rules.append(
            CompiledRule(
                rule_id=str(rule.id),
                title=rule.title,
                level=rule.level.name.lower() if rule.level else "informational",
                status=rule.status.name.lower() if rule.status else "unknown",
                tags=[str(tag) for tag in rule.tags],
                queries=queries,
            )
        )
    return CompiledRuleset(release=release, rules=rules, stats=dict(stats))
