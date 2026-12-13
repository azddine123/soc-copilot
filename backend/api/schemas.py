"""Modèles de réponse de l'API (Pydantic).

Les titres de règles Sigma et les noms de fichiers sont renvoyés à l'analyste ; ils ne sont
jamais envoyés au LLM.
"""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class _FromOrm(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class CaseSummaryItem(_FromOrm):
    """Une ligne de l'historique des cas."""

    id: uuid.UUID
    title: str
    origin: str
    status: str
    severity: str | None
    created_at: datetime
    updated_at: datetime
    events: int
    detections: int


class SourceFileItem(_FromOrm):
    """Un fichier importé, ou l'alerte collée."""

    filename: str
    file_format: str
    size_bytes: int
    event_count: int


class AlertItem(_FromOrm):
    """Une règle Sigma déclenchée (titre visible de l'analyste seulement)."""

    rule_title: str
    rule_level: str
    attack_tags: list[str]
    event_refs: list[str]


class ReportItem(_FromOrm):
    """Un rapport d'analyse, en résumé."""

    id: uuid.UUID
    mode: str
    status: str
    model: str
    created_at: datetime
    from_cache: bool


class MessageItem(_FromOrm):
    """Un message du fil de conversation."""

    role: str
    content: str
    mode: str | None
    report_id: uuid.UUID | None
    created_at: datetime


class CaseDetail(CaseSummaryItem):
    """Détail d'un cas : résumé, fichiers, alertes Sigma, rapports et messages."""

    case_summary: dict[str, Any] | None
    alert_source: str | None
    files: list[SourceFileItem]
    alerts: list[AlertItem]
    selected_refs: list[str]
    reports: list[ReportItem]
    messages: list[MessageItem]


class CasePage(BaseModel):
    """Une page de l'historique."""

    items: list[CaseSummaryItem]
    total: int


class EventItem(_FromOrm):
    """Un événement brut du cas."""

    event_ref: str
    timestamp: datetime | None
    channel: str | None
    event_code: str | None
    host_name: str | None
    user_name: str | None
    selected: bool
    duplicates: int
    fields: dict[str, Any]
    raw: str


class EventPage(BaseModel):
    """Une page de logs bruts."""

    items: list[EventItem]
    total: int


class RetrievalItem(_FromOrm):
    """Un extrait récupéré par la recherche ; ``in_context`` : présent dans le prompt."""

    rank: int
    doc_id: str
    source: str
    score: float
    excerpt: str
    in_context: bool


class FeedbackItem(_FromOrm):
    """Un retour de l'analyste sur un rapport."""

    action: str
    comment: str | None
    created_at: datetime


class ReportDetail(BaseModel):
    """Rapport complet : sortie stockée, vérification, mesures, sources et dernier retour."""

    id: uuid.UUID
    case_id: uuid.UUID
    mode: str
    status: str
    model: str
    prompt_version: str
    created_at: datetime
    from_cache: bool
    report: dict[str, Any] | None
    verification: dict[str, Any] | None
    error: str | None
    metrics: dict[str, Any]
    retrievals: list[RetrievalItem]
    feedback: FeedbackItem | None
