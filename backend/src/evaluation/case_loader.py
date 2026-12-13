"""Chargement d'un cas d'évaluation : fichiers bruts → cas préparé, enregistré et analysable.

Les fichiers d'un cas sont listés dans ``data/processed/ground_truth.csv`` (chemins relatifs à
``data/raw/``). Un cas bénin (C3) ne garde que les événements de son hôte, dans sa fenêtre de
5 minutes (``EventScope``, D53). En base, seuls les événements envoyés au LLM sont gardés
(``persist="selected"``) ; le cas est réutilisé d'un mode à l'autre et d'une reprise à l'autre.
"""

import csv
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path

from sqlalchemy.orm import Session

from src.analysis.case_alert import CaseAlert
from src.core.config import Settings
from src.detection.selector import selection_fingerprint
from src.detection.sigma_engine import CompiledRuleset
from src.ingestion.parsers import parse_file
from src.pipeline.case_import import EventScope, prepare_case
from src.storage.models import CaseOrigin, Conversation, EvalCase, EvalCorpus
from src.storage.repository import save_case


@lru_cache(maxsize=4)
def _files_by_case(ground_truth: Path, modified: float) -> dict[str, list[str]]:
    """``source_ref`` → fichiers, lus dans la vérité terrain (relue si le fichier change)."""
    del modified  # ne sert qu'à invalider le cache
    with ground_truth.open(newline="", encoding="utf-8") as handle:
        return {
            row["source_ref"]: [f for f in row["files"].split("|") if f]
            for row in csv.DictReader(handle)
        }


def case_files(settings: Settings, source_ref: str) -> list[Path]:
    """Chemins absolus des fichiers d'un cas.

    Raises:
        FileNotFoundError: cas absent de la vérité terrain, ou fichier manquant (``make sources``).
    """
    ground_truth = settings.paths.data_dir / "processed" / "ground_truth.csv"
    files = _files_by_case(ground_truth, ground_truth.stat().st_mtime).get(source_ref)
    if not files:
        raise FileNotFoundError(f"{source_ref} : absent de {ground_truth}")
    paths = [settings.paths.data_dir / "raw" / name for name in files]
    for path in paths:
        if not path.is_file():
            raise FileNotFoundError(f"{source_ref} : fichier manquant {path}")
    return paths


def load_eval_case(
    case: EvalCase,
    settings: Settings,
    ruleset: CompiledRuleset | None,
    *,
    session_factory: Callable[[], Session] | None,
) -> CaseAlert:
    """Prépare un cas d'évaluation et l'enregistre (une seule fois) en base.

    Args:
        case: ligne ``eval_cases`` ; ``conversation_id`` est rempli au premier chargement.
        settings: configuration (chemins, limites, budget de sélection).
        ruleset: règles Sigma converties, ou ``None``.
        session_factory: fabrique de sessions ; ``None`` pour ne rien écrire (tests).
    """
    sources = [
        source
        for path in case_files(settings, case.source_ref)
        for source in parse_file(path.name, path.read_bytes(), settings.ingestion)
    ]
    scope = (
        EventScope.from_raw_labels(case.raw_labels) if case.corpus == EvalCorpus.BENIGN else None
    )
    prepared = prepare_case(sources, ruleset, settings, scope=scope)
    case_id = case.conversation_id
    if session_factory is None:
        return CaseAlert.from_prepared(prepared, case_id)
    # Réutilisation seulement si la sélection est identique : sinon les événements stockés ne
    # seraient pas ceux envoyés au LLM (logs bruts, juge de la Phase 6).
    fingerprint = selection_fingerprint(prepared.selection)
    if case_id is not None:
        with session_factory() as session:
            stored = session.get(Conversation, case_id)
            if stored is None or stored.selection_hash != fingerprint:
                case_id = None
    if case_id is None:
        with session_factory() as session:
            case_id = save_case(
                session,
                prepared,
                title=case.source_ref,
                origin=CaseOrigin.EVALUATION,
                persist="selected",
            )
            row = session.get(EvalCase, case.id)
            if row is not None:
                row.conversation_id = case_id
            session.commit()
        case.conversation_id = case_id
    return CaseAlert.from_prepared(prepared, case_id)
