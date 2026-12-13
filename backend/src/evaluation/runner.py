"""Runner d'évaluation reprenable (cadrage § 6.6, D33).

- **Campagne figée** : ``create_run`` enregistre modèles, k, version et couverture de l'index,
  versions du prompt, du schéma et d'ATT&CK, commit git, et crée la file des éléments
  (cas × mode × répétition), tous ``pending``.
- **Campagne officielle** refusée tant que l'index n'est pas complet (D33) ; une campagne de
  développement (``official = false``) peut tourner sur l'index partiel, sans compter dans
  l'évaluation.
- **Équité** : l'ordre des modes alterne d'un cas à l'autre (A puis B, puis B puis A).
- **Reprise** : ``run_pending`` traite les éléments en attente dans l'ordre ; un quota du jour
  épuisé met la campagne en pause, les éléments restants restent ``pending`` et le lancement
  suivant reprend là. Le cache strict garantit qu'aucun appel n'est payé deux fois.
"""

import logging
import subprocess
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from src.analysis.analyzer import SEED, AnalysisResult
from src.analysis.case_alert import CaseAlert
from src.core.config import Settings
from src.detection.selector import SELECTION_VERSION
from src.evaluation.ground_truth import stratified_sample
from src.knowledge.catalog import IndexStatus
from src.knowledge.embeddings import EmbeddingQuotaExhaustedError
from src.llm.groq_client import DailyQuotaExceededError
from src.llm.prompts import PROMPT_VERSION
from src.llm.schemas import SCHEMA_VERSION
from src.storage.models import (
    AnalysisMode,
    EvalCase,
    EvalCorpus,
    EvalItemStatus,
    Evaluation,
    EvaluationRun,
    RunStatus,
)

logger = logging.getLogger(__name__)

_MODE_ORDERS = ([AnalysisMode.LLM, AnalysisMode.RAG], [AnalysisMode.RAG, AnalysisMode.LLM])


class IndexIncompleteError(RuntimeError):
    """Campagne officielle demandée alors que l'index n'est pas complet (D33)."""


class RecallNotFinalError(RuntimeError):
    """Campagne officielle sans mesure définitive du Recall@5 sur l'index figé (D51)."""


@dataclass(frozen=True)
class RunProgress:
    """Bilan d'un lancement du runner."""

    done: int
    failed: int
    pending: int
    stopped_on_quota: bool
    stopped_on_errors: bool = False  # trop d'erreurs consécutives (réseau, API) : en pause


class AnalyzerLike(Protocol):
    """Ce que le runner attend de l'analyseur (``Analyzer``)."""

    def run(
        self,
        alert: CaseAlert,
        use_rag: bool,
        *,
        model: str | None = None,
        repetition: int = 0,
        on_stage: Callable[[str, str], None] | None = None,
    ) -> AnalysisResult:
        """Analyse un cas dans un mode."""
        ...


EVTX_TACTIC_SAMPLE = 15  # cas EVTX de niveau tactique ajoutés aux 45 annotés (D55)


def evtx_sample(cases: list[EvalCase]) -> list[EvalCase]:
    """Échantillon EVTX de l'évaluation (D55) : 60 cas, déterministe.

    Les cas annotés au niveau technique sont tous gardés (45) ; 15 cas de niveau tactique
    seulement sont tirés par tactique (plus forts restes, au moins un par tactique, empreinte
    SHA-256 du ``source_ref``), comme l'échantillon d'annotation de la Phase 2.
    """
    annotated = [c for c in cases if c.expected_techniques]
    pool = [c for c in cases if not c.expected_techniques]
    rows = [{"source_ref": c.source_ref, "tactic": (c.expected_tactics or ["?"])[0]} for c in pool]
    drawn = {row["source_ref"] for row in stratified_sample(rows, "tactic", EVTX_TACTIC_SAMPLE)}
    picked = annotated + [c for c in pool if c.source_ref in drawn]
    return sorted(picked, key=lambda c: c.source_ref)


def git_commit() -> str | None:
    """Commit courant du dépôt (``git rev-parse HEAD``), ou ``None`` hors dépôt git."""
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],  # noqa: S607 — git du PATH, arguments fixes
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    commit = result.stdout.strip()
    return commit if len(commit) == 40 else None


# Clés de la configuration qui définissent le protocole : une campagne ne doit pas changer
# de protocole en cours de route (revue I3). Les autres (cas, limite) décrivent son périmètre.
PROTOCOL_KEYS = (
    "official",
    "models",
    "params",
    "rag",
    "kb_version",
    "index_coverage",
    "prompt_version",
    "schema_version",
    "selection_version",
    "attack_version",
    "sigma_release",
    "anonymization",
)


class ConfigDriftError(RuntimeError):
    """Reprise refusée : le protocole courant diffère de celui figé dans la campagne."""


def run_config(
    settings: Settings,
    *,
    official: bool,
    corpora: list[str],
    repetitions: int,
    model: str,
    index_status: IndexStatus,
    limit: int | None = None,
    source_refs: list[str] | None = None,
) -> dict[str, Any]:
    """Configuration figée d'une campagne (protocole et périmètre)."""
    return {
        "official": official,
        "models": {
            "analysis": model,
            "embedding": settings.embeddings.model,
            "embedding_dimensions": settings.embeddings.dimensions,
            "judge": settings.judge.model,
        },
        "params": {
            "temperature": settings.llm.temperature,
            "reasoning_effort": settings.llm.reasoning_effort,
            "max_completion_tokens": settings.llm.max_completion_tokens,
            "seed": SEED,
            "seed_on_retry": "seed + attempt",
        },
        "rag": {
            "top_k": settings.rag.top_k,
            "max_chunks_per_doc": settings.rag.max_chunks_per_doc,
            "rag_context_tokens": settings.token_budget.rag_context,
        },
        "selection": settings.selection.model_dump(),
        "selection_version": SELECTION_VERSION,
        "case_alert_tokens": settings.token_budget.case_alert,
        "kb_version": index_status.kb_version,
        "index_coverage": index_status.coverage,
        "prompt_version": PROMPT_VERSION,
        "schema_version": SCHEMA_VERSION,
        "attack_version": settings.knowledge.attack_version,
        "sigma_release": settings.knowledge.sigma_release,
        "anonymization": settings.anonymization.enabled,
        "corpora": corpora,
        "repetitions": repetitions,
        "limit": limit,
        "evtx_sample": {"annotated": "all", "by_tactic": EVTX_TACTIC_SAMPLE},
        "source_refs": source_refs,
    }


def check_resume(stored: dict[str, Any], current: dict[str, Any], *, force: bool) -> list[str]:
    """Compare le protocole figé et le protocole courant avant une reprise.

    Returns:
        Les clés qui diffèrent (triées). Une campagne de développement ne fait que les signaler.

    Raises:
        ConfigDriftError: campagne officielle dont le protocole a changé, sans ``force``.
    """
    keys = (*PROTOCOL_KEYS, "selection", "case_alert_tokens")
    drift = sorted(k for k in keys if k in stored and stored.get(k) != current.get(k))
    if drift and stored.get("official") and not force:
        raise ConfigDriftError(
            "Le protocole a changé depuis le début de la campagne ("
            + ", ".join(drift)
            + ") : reprise refusée. Créer une nouvelle campagne, ou --force (journalisé)."
        )
    return drift


def retry_failed(session_factory: Callable[[], Session], run_id: uuid.UUID) -> int:
    """Remet en attente les éléments en échec (panne passagère) ; renvoie leur nombre."""
    with session_factory() as session:
        items = session.scalars(
            select(Evaluation).where(
                Evaluation.run_id == run_id, Evaluation.status == EvalItemStatus.FAILED
            )
        ).all()
        for item in items:
            item.status = EvalItemStatus.PENDING
            item.error = None
        session.commit()
        return len(items)


def check_recall(recall: dict[str, Any] | None, index_status: IndexStatus) -> None:
    """Exige une mesure définitive du Recall@5 faite sur l'index de la campagne (D51).

    Raises:
        RecallNotFinalError: mesure absente, provisoire, ou faite sur un autre index.
    """
    if recall is None:
        raise RecallNotFinalError(
            "Recall@5 définitif absent (data/processed/retrieval_recall.json) : `make recall` "
            "sur l'index complet avant la campagne officielle."
        )
    if recall.get("provisional", True):
        raise RecallNotFinalError("Le Recall@5 enregistré est provisoire : remesurer.")
    if (
        recall.get("kb_version") != index_status.kb_version
        or recall.get("coverage") != index_status.coverage
    ):
        raise RecallNotFinalError(
            "Le Recall@5 a été mesuré sur un autre index (version ou couverture) : remesurer."
        )


def create_run(
    session: Session | None,
    name: str,
    *,
    official: bool,
    corpora: list[str],
    repetitions: int,
    model: str,
    index_status: IndexStatus,
    settings: Settings,
    limit: int | None = None,
    recall: dict[str, Any] | None = None,
    source_refs: list[str] | None = None,
) -> EvaluationRun:
    """Crée une campagne, sa configuration figée et sa file d'éléments ``pending``.

    Args:
        session: session ouverte ; l'appelant valide la transaction.
        name: nom unique de la campagne.
        official: campagne comptée dans l'évaluation (index complet et Recall définitif exigés).
        corpora: corpus inclus (``mordor``, ``evtx``, ``benign``).
        repetitions: nombre de répétitions par cas et par mode (variance, § 6.5).
        model: modèle d'analyse (identifiant exact).
        index_status: version et couverture de l'index.
        settings: configuration (k, versions…).
        limit: nombre maximal de cas (développement).
        recall: contenu de ``retrieval_recall.json`` (campagne officielle).
        source_refs: cas précis à évaluer (test de fumée) ; remplace l'échantillon EVTX.

    Raises:
        IndexIncompleteError: campagne officielle sur un index incomplet.
        RecallNotFinalError: campagne officielle sans Recall@5 définitif sur cet index.
    """
    if official:
        if not index_status.complete:
            raise IndexIncompleteError(
                f"Index incomplet ({index_status.indexed} / {index_status.total} extraits) : "
                "campagne officielle refusée (D33). Utiliser --dev ou attendre l'indexation."
            )
        check_recall(recall, index_status)
    if session is None:
        msg = "Une session est nécessaire pour créer la campagne."
        raise ValueError(msg)

    config = run_config(
        settings,
        official=official,
        corpora=corpora,
        repetitions=repetitions,
        model=model,
        index_status=index_status,
        limit=limit,
        source_refs=source_refs,
    )
    run = EvaluationRun(name=name, config=config, git_commit=git_commit())
    session.add(run)
    session.flush()

    query = (
        select(EvalCase)
        .where(EvalCase.corpus.in_([EvalCorpus(c) for c in corpora]))
        .order_by(EvalCase.corpus, EvalCase.source_ref)
    )
    cases = list(session.scalars(query))
    evtx = [c for c in cases if c.corpus == EvalCorpus.EVTX]
    if source_refs is not None:
        cases = [c for c in cases if c.source_ref in set(source_refs)]
    elif evtx:  # échantillon EVTX de l'évaluation (D55), en développement comme en officiel
        kept = {c.id for c in evtx_sample(evtx)}
        cases = [c for c in cases if c.corpus != EvalCorpus.EVTX or c.id in kept]
    if limit:
        cases = cases[:limit]
    position = 0
    for repetition in range(repetitions):
        for case_index, case in enumerate(cases):
            for order_index, mode in enumerate(_MODE_ORDERS[case_index % 2]):
                session.add(
                    Evaluation(
                        run_id=run.id,
                        case_id=case.id,
                        mode=mode,
                        rag_k=settings.rag.top_k if mode == AnalysisMode.RAG else 0,
                        repetition=repetition,
                        status=EvalItemStatus.PENDING,
                        metrics={"position": position, "order_index": order_index},
                    )
                )
                position += 1
    session.flush()
    logger.info("Campagne %s : %d cas, %d éléments", name, len(cases), position)
    return run


def _pending(session: Session, run_id: uuid.UUID) -> list[Evaluation]:
    items = session.scalars(
        select(Evaluation).where(
            Evaluation.run_id == run_id, Evaluation.status == EvalItemStatus.PENDING
        )
    ).all()
    return sorted(items, key=lambda item: int((item.metrics or {}).get("position", 0)))


def _count(session: Session, run_id: uuid.UUID, status: EvalItemStatus) -> int:
    return len(
        session.scalars(
            select(Evaluation.id).where(Evaluation.run_id == run_id, Evaluation.status == status)
        ).all()
    )


def run_pending(
    session_factory: Callable[[], Session],
    run_id: uuid.UUID,
    analyzer: AnalyzerLike,
    *,
    load_case: Callable[[EvalCase], CaseAlert],
    max_consecutive_errors: int = 3,
) -> RunProgress:
    """Traite les éléments en attente d'une campagne, dans l'ordre, jusqu'au quota du jour.

    Args:
        session_factory: fabrique de sessions.
        run_id: campagne à faire avancer.
        analyzer: analyseur (``Analyzer``).
        load_case: prépare un cas d'évaluation (``load_eval_case`` en production).
        max_consecutive_errors: au-delà, la campagne se met en pause (panne réseau ou API) au
            lieu de marquer toute la file en échec ; ``retry_failed`` les remet en attente.

    Returns:
        Le bilan : éléments faits, en échec et en attente, et arrêt sur quota.
    """
    with session_factory() as session:
        run = session.get(EvaluationRun, run_id)
        if run is None:
            raise ValueError(f"Campagne inconnue : {run_id}")
        model = str(run.config["models"]["analysis"])
        run.status = RunStatus.RUNNING
        session.commit()
        items = _pending(session, run_id)

    # Un seul cas en mémoire : les modes d'un même cas se suivent dans la file, et garder tous
    # les cas préparés (événements bruts compris) dépasserait la RAM sur ~100 cas Mordor.
    loaded: tuple[uuid.UUID, CaseAlert] | None = None
    stopped = stopped_on_errors = False
    errors_in_a_row = 0
    # Traçabilité de chaque élément : code et protocole réellement utilisés (revue I3).
    trace = {
        "git_commit": git_commit(),
        "prompt_version": PROMPT_VERSION,
        "schema_version": SCHEMA_VERSION,
    }
    try:
        for item in items:
            with session_factory() as session:
                current = session.get(Evaluation, item.id)
                if current is None or current.status != EvalItemStatus.PENDING:
                    continue
                case = session.get(EvalCase, current.case_id)
                metrics = {**(current.metrics or {}), **trace}
                try:
                    if loaded is None or loaded[0] != current.case_id:
                        loaded = None  # libère le cas précédent avant de charger le suivant
                        loaded = (current.case_id, load_case(case))
                    result = analyzer.run(
                        loaded[1],
                        current.mode == AnalysisMode.RAG,
                        model=model,
                        repetition=current.repetition,
                    )
                except (DailyQuotaExceededError, EmbeddingQuotaExhaustedError) as exc:
                    logger.warning("Quota du jour atteint : campagne en pause (%s)", exc)
                    stopped = True
                    break
                except Exception as exc:  # erreur propre au cas : on la note et on continue
                    logger.exception("Élément %s en échec", current.id)
                    current.status = EvalItemStatus.FAILED
                    current.metrics = metrics
                    current.error = f"{type(exc).__name__} : {exc}"[:2000]
                    session.commit()
                    continue
                metrics.update(result.metrics)
                metrics["status"] = result.status
                current.metrics = metrics
                current.report_id = result.report_id
                current.error = result.error
                failed = result.status == "error"
                current.status = EvalItemStatus.FAILED if failed else EvalItemStatus.DONE
                session.commit()
                logger.info(
                    "Élément %s (%s, répétition %d) : %s",
                    case.source_ref if case else current.case_id,
                    current.mode.value,
                    current.repetition,
                    result.status,
                )
                errors_in_a_row = errors_in_a_row + 1 if failed else 0
                if errors_in_a_row >= max_consecutive_errors:
                    logger.warning(
                        "%d erreurs consécutives : campagne en pause (panne probable). "
                        "Reprendre avec --resume --retry-failed.",
                        errors_in_a_row,
                    )
                    stopped_on_errors = True
                    break
    finally:  # y compris sur Ctrl-C : la campagne n'est jamais laissée « running »
        with session_factory() as session:
            run = session.get(EvaluationRun, run_id)
            pending = _count(session, run_id, EvalItemStatus.PENDING)
            if run is not None:
                run.status = RunStatus.PAUSED if pending else RunStatus.COMPLETED
            progress = RunProgress(
                done=_count(session, run_id, EvalItemStatus.DONE),
                failed=_count(session, run_id, EvalItemStatus.FAILED),
                pending=pending,
                stopped_on_quota=stopped,
                stopped_on_errors=stopped_on_errors,
            )
            session.commit()
    return progress
