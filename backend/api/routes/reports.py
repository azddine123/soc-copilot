"""Routes des rapports : détail, sources RAG, retours de l'analyste et exports."""

import json
import uuid
from collections.abc import Callable
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.deps import get_session_factory_dep, get_settings_dep
from api.schemas import FeedbackItem, ReportDetail
from src.analysis.navigator import navigator_layer
from src.core.config import Settings
from src.llm.schemas import LLMOutput
from src.storage.models import (
    AnalystFeedback,
    CaseStatus,
    Conversation,
    FeedbackAction,
    Report,
    ReportStatus,
    Retrieval,
)

router = APIRouter(prefix="/api/reports", tags=["rapports"])

NOT_FOUND = "Rapport introuvable : recharger le cas."
NOT_VALID = "Ce rapport n'est pas valide : relancer l'analyse avant de le valider ou l'exporter."

SessionFactory = Annotated[Callable[[], Session], Depends(get_session_factory_dep)]


class FeedbackRequest(BaseModel):
    """Corps de ``POST /api/reports/{id}/feedback``."""

    action: FeedbackAction
    comment: str | None = None


def _report_or_404(session: Session, report_id: uuid.UUID) -> Report:
    report = session.get(Report, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    return report


def _latest_feedback(session: Session, report_id: uuid.UUID) -> AnalystFeedback | None:
    return session.scalars(
        select(AnalystFeedback)
        .where(AnalystFeedback.report_id == report_id)
        .order_by(AnalystFeedback.created_at.desc(), AnalystFeedback.id.desc())
        .limit(1)
    ).first()


def _detail(session: Session, report: Report) -> ReportDetail:
    retrievals = session.scalars(
        select(Retrieval).where(Retrieval.report_id == report.id).order_by(Retrieval.rank)
    ).all()
    feedback = _latest_feedback(session, report.id)
    return ReportDetail(
        id=report.id,
        case_id=report.conversation_id,
        mode=report.mode,
        status=report.status,
        model=report.model,
        prompt_version=report.prompt_version,
        created_at=report.created_at,
        from_cache=report.from_cache,
        report=report.output,
        verification=report.verification,
        error=report.error,
        metrics={
            "prompt_tokens": report.prompt_tokens,
            "completion_tokens": report.completion_tokens,
            "cached_tokens": report.cached_tokens,
            "reasoning_tokens": report.reasoning_tokens,
            "embedding_tokens": report.embedding_tokens,
            "llm_latency_ms": report.llm_latency_ms,
            "total_latency_ms": report.total_latency_ms,
            "cost_usd_equivalent": float(report.cost_usd_equivalent or 0),
            "attempts": report.attempts,
        },
        retrievals=list(retrievals),
        feedback=FeedbackItem.model_validate(feedback) if feedback else None,
    )


@router.get("/{report_id}", summary="Rapport, vérification, mesures et sources RAG")
def get_report(report_id: uuid.UUID, session_factory: SessionFactory) -> ReportDetail:
    """Sortie stockée, vérification, mesures, sources RAG (``in_context``) et dernier retour."""
    with session_factory() as session:
        return _detail(session, _report_or_404(session, report_id))


@router.post("/{report_id}/feedback", status_code=201, summary="Valider ou marquer FP")
def post_feedback(
    report_id: uuid.UUID, request: FeedbackRequest, session_factory: SessionFactory
) -> FeedbackItem:
    """Enregistre le retour (historique conservé) et met à jour le statut du cas."""
    with session_factory() as session:
        report = _report_or_404(session, report_id)
        if report.status != ReportStatus.OK:
            raise HTTPException(status_code=409, detail=NOT_VALID)
        feedback = AnalystFeedback(
            report_id=report.id, action=request.action, comment=request.comment or None
        )
        session.add(feedback)
        case = session.get(Conversation, report.conversation_id)
        if case is not None:
            case.status = CaseStatus(request.action.value)
        session.commit()
        return FeedbackItem.model_validate(feedback)


@router.get("/{report_id}/export", summary="Exporter le rapport (JSON ou ATT&CK Navigator)")
def export_report(
    report_id: uuid.UUID,
    session_factory: SessionFactory,
    settings: Annotated[Settings, Depends(get_settings_dep)],
    format: Annotated[Literal["json", "navigator"], Query()] = "json",
) -> Response:
    """Fichier JSON téléchargeable : ``rapport-<id>.json`` ou ``navigator-<id>.json``."""
    with session_factory() as session:
        report = _report_or_404(session, report_id)
        if report.status != ReportStatus.OK or not report.output:
            raise HTTPException(status_code=409, detail=NOT_VALID)
        short = str(report.id)[:8]
        if format == "navigator":
            payload: dict[str, Any] = navigator_layer(
                LLMOutput.model_validate(report.output["output"]),
                name=f"soc-copilot {short} ({report.mode})",
                attack_version=settings.knowledge.attack_version or "20",
                verification=report.verification,
            )
            filename = f"navigator-{short}.json"
        else:
            payload = _detail(session, report).model_dump(mode="json")
            filename = f"rapport-{short}.json"
    return Response(
        content=json.dumps(payload, ensure_ascii=False, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
