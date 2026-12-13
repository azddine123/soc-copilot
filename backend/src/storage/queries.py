"""Lectures en base pour l'API : historique, détail et logs bruts d'un cas."""

import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from src.analysis.case_alert import alert_source
from src.storage.models import (
    Alert,
    CaseOrigin,
    Conversation,
    Event,
    Message,
    Report,
    SourceFile,
)

DEFAULT_ORIGINS = (CaseOrigin.UI, CaseOrigin.DEMO)


def _counts(session: Session, ids: list[uuid.UUID]) -> tuple[dict, dict]:
    if not ids:
        return {}, {}
    events = dict(
        session.execute(
            select(Event.conversation_id, func.count())
            .where(Event.conversation_id.in_(ids))
            .group_by(Event.conversation_id)
        ).all()
    )
    alerts = dict(
        session.execute(
            select(Alert.conversation_id, func.count())
            .where(Alert.conversation_id.in_(ids))
            .group_by(Alert.conversation_id)
        ).all()
    )
    return events, alerts


def _summary_item(case: Conversation, events: int, detections: int) -> dict[str, Any]:
    return {
        "id": case.id,
        "title": case.title,
        "origin": case.origin,
        "status": case.status,
        "severity": case.severity,
        "created_at": case.created_at,
        "updated_at": case.updated_at,
        "events": events,
        "detections": detections,
    }


def list_cases(
    session: Session, *, origins: tuple[CaseOrigin, ...], offset: int, limit: int
) -> tuple[list[dict[str, Any]], int]:
    """Historique, du plus récent au plus ancien, filtré par origine."""
    where = Conversation.origin.in_(origins)
    total = session.scalar(select(func.count()).select_from(Conversation).where(where)) or 0
    cases = session.scalars(
        select(Conversation)
        .where(where)
        .order_by(Conversation.created_at.desc(), Conversation.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    events, alerts = _counts(session, [c.id for c in cases])
    items = [_summary_item(c, events.get(c.id, 0), alerts.get(c.id, 0)) for c in cases]
    return items, total


def case_detail(session: Session, case_id: uuid.UUID) -> dict[str, Any] | None:
    """Détail d'un cas, ou ``None`` s'il n'existe pas."""
    case = session.get(Conversation, case_id)
    if case is None:
        return None
    files = session.scalars(
        select(SourceFile)
        .where(SourceFile.conversation_id == case_id)
        .order_by(SourceFile.created_at, SourceFile.filename)
    ).all()
    alerts = session.scalars(
        select(Alert).where(Alert.conversation_id == case_id).order_by(Alert.created_at)
    ).all()
    selected = session.scalars(
        select(Event.event_ref)
        .where(Event.conversation_id == case_id, Event.selected.is_(True))
        .order_by(Event.seq)
    ).all()
    reports = session.scalars(
        select(Report).where(Report.conversation_id == case_id).order_by(Report.created_at)
    ).all()
    messages = session.scalars(
        select(Message).where(Message.conversation_id == case_id).order_by(Message.created_at)
    ).all()
    events, _ = _counts(session, [case_id])
    return {
        **_summary_item(case, events.get(case_id, 0), len(alerts)),
        "case_summary": case.case_summary,
        "alert_source": alert_source(len(alerts)),
        "files": files,
        "alerts": alerts,
        "selected_refs": list(selected),
        "reports": reports,
        "messages": messages,
    }


def list_events(
    session: Session,
    case_id: uuid.UUID,
    *,
    selected: bool | None,
    offset: int,
    limit: int,
) -> tuple[list[Event], int]:
    """Logs bruts d'un cas, dans l'ordre de leurs références."""
    where = [Event.conversation_id == case_id]
    if selected is not None:
        where.append(Event.selected.is_(selected))
    total = session.scalar(select(func.count()).select_from(Event).where(*where)) or 0
    items = session.scalars(
        select(Event).where(*where).order_by(Event.seq).offset(offset).limit(limit)
    ).all()
    return list(items), total
