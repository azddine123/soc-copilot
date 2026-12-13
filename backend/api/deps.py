"""Dépendances partagées des routes : configuration, sessions, analyseur unique et verrou.

Un seul ``Analyzer`` (donc un seul ``GroqClient``) par processus : les compteurs de quota sont
partagés. ``ANALYSIS_LOCK`` garantit qu'une seule analyse appelle l'API à la fois.
"""

import logging
import threading
from collections.abc import Callable

from fastapi import HTTPException
from sqlalchemy.orm import Session

from src.analysis.analyzer import Analyzer
from src.analysis.factory import MissingApiKeyError, create_analyzer
from src.core.config import Settings, get_settings
from src.detection.sigma_engine import CompiledRuleset
from src.knowledge.attack import AttackCatalog
from src.llm import wait_notice
from src.storage.database import get_session_factory

logger = logging.getLogger(__name__)

ANALYSIS_LOCK = threading.Lock()

_analyzer: Analyzer | None = None
_analyzer_lock = threading.Lock()
_ruleset: CompiledRuleset | None = None
_ruleset_loaded = False


def get_settings_dep() -> Settings:
    """Configuration de l'application (mise en cache)."""
    return get_settings()


def get_session_factory_dep() -> Callable[[], Session]:
    """Fabrique de sessions SQLAlchemy de l'application."""
    return get_session_factory()


def get_ruleset() -> CompiledRuleset | None:
    """Règles Sigma converties, chargées une seule fois ; ``None`` sans ``make ruleset``."""
    global _ruleset, _ruleset_loaded
    with _analyzer_lock:
        if not _ruleset_loaded:
            path = get_settings().paths.data_dir / "processed" / "sigma_ruleset.json"
            if path.exists():
                _ruleset = CompiledRuleset.load(path)
            else:
                logger.warning("Pas de règles Sigma (%s) : lancer `make ruleset`.", path)
            _ruleset_loaded = True
        return _ruleset


def get_analyzer() -> Analyzer:
    """Analyseur unique, créé au premier appel ; 503 si une clé d'API manque."""
    global _analyzer
    with _analyzer_lock:
        if _analyzer is None:
            try:
                _analyzer = create_analyzer(
                    get_settings(), get_session_factory(), on_wait=wait_notice.notify
                )
            except MissingApiKeyError as exc:
                raise HTTPException(
                    status_code=503,
                    detail=f"{exc} Ajouter la clé dans .env, puis redémarrer le backend.",
                ) from exc
        return _analyzer


def reset_analyzer() -> None:
    """Oublie l'analyseur (tests, changement de configuration)."""
    global _analyzer
    with _analyzer_lock:
        _analyzer = None


def get_attack_catalog() -> AttackCatalog:
    """Catalogue ATT&CK de la version figée (métriques de l'évaluation), chargé une fois."""
    from src.evaluation.campaign import attack_catalog

    return attack_catalog(get_settings())
