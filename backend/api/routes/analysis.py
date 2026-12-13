"""Route d'analyse : mode A, mode B ou comparaison, suivie en flux SSE.

L'analyse est synchrone ; elle tourne dans un thread de travail (``stream_worker``). Une seule
analyse appelle l'API à la fois (``ANALYSIS_LOCK``) : une deuxième attend son tour et le dit
(étape ``queue``). Le thread n'est jamais interrompu, même si le client ferme le flux : un
appel déjà payé est toujours enregistré.
"""

import uuid
from collections.abc import Callable
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from api.deps import (
    ANALYSIS_LOCK,
    get_analyzer,
    get_session_factory_dep,
    get_settings_dep,
)
from api.sse import Emit, stream_worker
from api.stages import StageTracker
from src.analysis.analyzer import Analyzer
from src.analysis.case_alert import CaseAlert
from src.analysis.case_store import CaseNotFoundError, SelectionDriftError, load_case_alert
from src.core.config import Settings
from src.knowledge.embeddings import EmbeddingQuotaExhaustedError
from src.llm import wait_notice
from src.llm.groq_client import DailyQuotaExceededError

router = APIRouter(prefix="/api/cases", tags=["analyse"])

INVALID_MESSAGE = (
    "Sortie du modèle invalide après 2 tentatives (rapport enregistré comme invalide)."
)


class AnalyzeRequest(BaseModel):
    """Corps de ``POST /api/cases/{id}/analyze``."""

    mode: Literal["llm", "rag", "compare"]
    model: Literal["analysis", "dev"] = "analysis"


def _error(message: str, action: str, mode: str, report_id: uuid.UUID | None) -> dict[str, Any]:
    return {"message": message, "action": action, "mode": mode, "report_id": report_id}


def acquire_analysis_lock(emit: Emit, mode: str) -> None:
    """Prend le verrou partagé ; s'il est pris, annonce l'attente (étape ``queue``)."""
    if ANALYSIS_LOCK.acquire(blocking=False):
        return
    queue = StageTracker(mode)
    emit("stage", queue.event("queue", "start"))
    ANALYSIS_LOCK.acquire()
    emit("stage", queue.event("queue", "done"))


def rate_limit_listener(analyzer: Analyzer, emit: Emit) -> Callable[[str, float], None]:
    """Écouteur d'attente de quota : événement ``rate_limit`` pour la requête courante."""

    def on_wait(waited_model: str, seconds: float) -> None:
        emit(
            "rate_limit",
            {
                "model": waited_model,
                "wait_seconds": round(seconds, 1),
                "remaining_requests_today": _remaining(analyzer, waited_model),
            },
        )

    return on_wait


def analysis_work(
    analyzer: Analyzer, alert: CaseAlert, modes: list[str], model: str
) -> Callable[[Emit], None]:
    """Travail exécuté dans le thread : verrou, puis chaque mode dans l'ordre demandé."""

    def work(emit: Emit) -> None:
        wait_notice.listener.set(rate_limit_listener(analyzer, emit))
        acquire_analysis_lock(emit, modes[0])
        try:
            for mode in modes:
                if not _run_mode(analyzer, alert, mode, model, emit):
                    break
        finally:
            ANALYSIS_LOCK.release()

    return work


def _remaining(analyzer: Analyzer, model: str) -> int | None:
    remaining = getattr(analyzer.llm, "remaining_requests_today", None)
    return remaining(model) if callable(remaining) else None


def _run_mode(analyzer: Analyzer, alert: CaseAlert, mode: str, model: str, emit: Emit) -> bool:
    """Analyse dans un mode ; ``False`` si la suite d'une comparaison doit être abandonnée."""
    tracker = StageTracker(mode)
    try:
        result = analyzer.run(
            alert,
            mode == "rag",
            model=model,
            on_stage=lambda stage, status: emit("stage", tracker.event(stage, status)),
        )
    except DailyQuotaExceededError:
        emit(
            "error",
            _error(
                "Quota Groq du jour épuisé.",
                "Réessayer demain, ou rejouer un cas déjà en cache.",
                mode,
                None,
            ),
        )
        return False
    except EmbeddingQuotaExhaustedError:
        emit(
            "error",
            _error(
                "Quota Gemini du jour épuisé : le mode B est indisponible.",
                "Lancer le mode A.",
                mode,
                None,
            ),
        )
        return True
    if result.status == "ok" and result.report is not None:
        emit(
            "report",
            {
                "mode": mode,
                "report_id": result.report_id,
                "status": "ok",
                "from_cache": bool(result.metrics.get("from_cache")),
                "report": result.report.model_dump(mode="json"),
            },
        )
    elif result.status == "invalid":
        emit("error", _error(INVALID_MESSAGE, "Relancer l'analyse.", mode, result.report_id))
    else:
        message = result.error or "Erreur pendant l'analyse."
        emit("error", _error(message, "Réessayer.", mode, result.report_id))
    return True


@router.post("/{case_id}/analyze", summary="Analyser un cas (flux SSE)")
def analyze_case(
    case_id: uuid.UUID,
    request: AnalyzeRequest,
    settings: Annotated[Settings, Depends(get_settings_dep)],
    session_factory: Annotated[Callable[[], Session], Depends(get_session_factory_dep)],
    analyzer: Annotated[Analyzer, Depends(get_analyzer)],
) -> StreamingResponse:
    """Événements : ``stage``, ``rate_limit``, ``report``, ``error``, puis toujours ``done``."""
    with session_factory() as session:
        try:
            alert = load_case_alert(session, case_id, settings)
        except CaseNotFoundError as exc:
            raise HTTPException(
                status_code=404, detail="Cas introuvable : recharger l'historique."
            ) from exc
        except SelectionDriftError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    modes = ["llm", "rag"] if request.mode == "compare" else [request.mode]
    model = settings.llm.dev_model if request.model == "dev" else settings.llm.analysis_model
    return StreamingResponse(
        stream_worker(analysis_work(analyzer, alert, modes, model)),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
