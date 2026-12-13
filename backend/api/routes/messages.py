"""Questions de suivi streamées : événements ``stage``, ``token``, puis ``done``.

Le verrou des analyses est partagé : une question attend la fin d'une analyse en cours.
"""

import uuid
from collections.abc import Callable
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from api.deps import ANALYSIS_LOCK, get_analyzer, get_session_factory_dep, get_settings_dep
from api.routes.analysis import acquire_analysis_lock, rate_limit_listener
from api.sse import Emit, stream_worker
from api.stages import StageTracker
from src.analysis.analyzer import Analyzer
from src.analysis.followup import NoReportError, answer_followup, latest_ok_report
from src.core.config import Settings
from src.knowledge.embeddings import EmbeddingQuotaExhaustedError
from src.llm import wait_notice
from src.llm.groq_client import DailyQuotaExceededError, GroqError
from src.llm.prompts import PromptBudgetError
from src.storage.models import Conversation

router = APIRouter(prefix="/api/cases", tags=["questions de suivi"])

NO_REPORT = "Aucun rapport valide sur ce cas : lancer d'abord une analyse."


class MessageRequest(BaseModel):
    """Corps de ``POST /api/cases/{id}/messages``."""

    question: str = Field(min_length=1, max_length=4000)
    mode: Literal["llm", "rag"] = "llm"


def _error(message: str, action: str, mode: str) -> dict[str, Any]:
    return {"message": message, "action": action, "mode": mode, "report_id": None}


@router.post("/{case_id}/messages", summary="Poser une question de suivi (flux SSE)")
def ask_followup(
    case_id: uuid.UUID,
    request: MessageRequest,
    settings: Annotated[Settings, Depends(get_settings_dep)],
    session_factory: Annotated[Callable[[], Session], Depends(get_session_factory_dep)],
    analyzer: Annotated[Analyzer, Depends(get_analyzer)],
) -> StreamingResponse:
    """Événements : ``stage`` (``retrieval`` en mode B, ``llm``), ``token``, puis ``done``."""
    question = request.question.strip()
    if not question:
        raise HTTPException(status_code=422, detail="Question vide : écrire une question.")
    with session_factory() as session:
        if session.get(Conversation, case_id) is None:
            raise HTTPException(status_code=404, detail="Cas introuvable : recharger l'historique.")
        if latest_ok_report(session, case_id, request.mode) is None:
            raise HTTPException(status_code=409, detail=NO_REPORT)
    use_rag = request.mode == "rag"
    if use_rag and analyzer.retriever is None:
        raise HTTPException(
            status_code=503,
            detail=(
                "Mode B indisponible (base documentaire non connectée) : "
                "poser la question en mode A."
            ),
        )
    mode = request.mode

    def work(emit: Emit) -> dict[str, Any]:
        wait_notice.listener.set(rate_limit_listener(analyzer, emit))
        acquire_analysis_lock(emit, mode)
        tracker = StageTracker(mode)
        try:
            message_id = answer_followup(
                session_factory,
                case_id,
                question,
                use_rag=use_rag,
                llm=analyzer.llm,
                retriever=analyzer.retriever,
                settings=settings,
                on_token=lambda text: emit("token", {"text": text}),
                on_stage=lambda stage, status: emit("stage", tracker.event(stage, status)),
            )
        except NoReportError:
            emit("error", _error(NO_REPORT, "Lancer une analyse.", mode))
        except DailyQuotaExceededError:
            emit(
                "error",
                _error(
                    "Quota Groq du jour épuisé.",
                    "Réessayer demain, ou rejouer une question déjà en cache.",
                    mode,
                ),
            )
        except EmbeddingQuotaExhaustedError:
            emit(
                "error",
                _error(
                    "Quota Gemini du jour épuisé : le mode B est indisponible.",
                    "Poser la question en mode A.",
                    mode,
                ),
            )
        except PromptBudgetError:
            emit("error", _error("Question trop longue.", "Raccourcir la question.", mode))
        except GroqError as exc:
            emit("error", _error(str(exc), "Réessayer.", mode))
        else:
            return {"message_id": str(message_id)}
        finally:
            ANALYSIS_LOCK.release()
        return {"message_id": None}

    return StreamingResponse(
        stream_worker(work),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
