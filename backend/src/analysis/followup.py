"""Questions de suivi sur un cas déjà analysé (cadrage § 5.7), réponse streamée.

Le prompt reprend le résumé du dernier rapport valide, le résumé du cas (celui de la
sélection), les derniers échanges et la question ; en mode B, quelques extraits de la base.
Aucun titre de règle, tag de règle ni nom de fichier n'y entre. Le message de l'analyste est
enregistré tout de suite ; la réponse, seulement si elle est complète.
"""

import uuid
from collections.abc import Callable
from typing import Any, Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from src.core.config import Settings
from src.core.tokens import count_tokens
from src.llm.prompts import (
    PromptBudgetError,
    build_followup_messages,
    followup_report_summary,
)
from src.rag.retriever import format_context
from src.storage.models import (
    AnalysisMode,
    Conversation,
    Message,
    MessageRole,
    Report,
    ReportStatus,
)

FOLLOWUP_SEED = 0


class NoReportError(LookupError):
    """Le cas n'a aucun rapport valide : il faut d'abord l'analyser."""


class StreamingLLM(Protocol):
    """Ce dont la question de suivi a besoin du client LLM."""

    def stream_chat(
        self, messages: list[dict[str, str]], *, model: str, params: dict[str, Any], purpose: str
    ) -> Any:  # noqa: ANN401 — itérateur de fragments
        """Fragments de la réponse."""
        ...


def latest_ok_report(session: Session, case_id: uuid.UUID, mode: str) -> Report | None:
    """Dernier rapport valide du cas, dans le mode demandé de préférence, sinon dans l'autre."""
    reports = session.scalars(
        select(Report)
        .where(Report.conversation_id == case_id, Report.status == ReportStatus.OK)
        .order_by(Report.created_at.desc())
    ).all()
    same_mode = [r for r in reports if r.mode == mode]
    return (same_mode or list(reports) or [None])[0]


def _history(session: Session, case_id: uuid.UUID) -> list[tuple[str, str]]:
    """Échanges de suivi complets (question, réponse), du plus ancien au plus récent."""
    messages = session.scalars(
        select(Message)
        .where(Message.conversation_id == case_id)
        .order_by(Message.created_at, Message.id)
    ).all()
    exchanges: list[tuple[str, str]] = []
    pending: str | None = None
    for message in messages:
        if message.role == MessageRole.USER:
            pending = message.content
        elif message.role == MessageRole.ASSISTANT and message.report_id is None and pending:
            exchanges.append((pending, message.content))
            pending = None
    return exchanges


def _fit(
    build: Callable[[list[tuple[str, str]]], list[dict[str, str]]],
    history: list[tuple[str, str]],
    settings: Settings,
) -> list[dict[str, str]]:
    """Rogne l'historique (les plus anciens d'abord) pour tenir sous la limite TPM."""
    limit = settings.analysis_tpm_limit
    exchanges = settings.followup.history_exchanges
    kept = history[-exchanges:] if exchanges else []
    while True:
        messages = build(kept)
        total = sum(count_tokens(m["content"]) for m in messages)
        total += settings.followup.max_completion_tokens
        if limit is None or total <= limit:
            return messages
        if not kept:
            raise PromptBudgetError("request", total, limit)
        kept = kept[1:]


def answer_followup(
    session_factory: Callable[[], Session],
    case_id: uuid.UUID,
    question: str,
    *,
    use_rag: bool,
    llm: StreamingLLM,
    retriever: Any,  # noqa: ANN401 — Retriever, ou None en mode A
    settings: Settings,
    on_token: Callable[[str], None],
    on_stage: Callable[[str, str], None],
) -> uuid.UUID:
    """Répond à une question de suivi en streaming ; renvoie l'identifiant de la réponse.

    Raises:
        NoReportError: aucun rapport valide sur le cas.
        DailyQuotaExceededError, EmbeddingQuotaExhaustedError, GroqError: échec de l'appel ;
            la question reste enregistrée, la réponse partielle ne l'est pas.
    """
    mode = AnalysisMode.RAG if use_rag else AnalysisMode.LLM
    with session_factory() as session:
        report = latest_ok_report(session, case_id, mode.value)
        case = session.get(Conversation, case_id)
        if report is None or case is None or not report.output:
            raise NoReportError(str(case_id))
        summary = followup_report_summary(report.output.get("output") or {})
        case_summary = dict(case.case_summary or {})
        history = _history(session, case_id)
        session.add(
            Message(conversation_id=case_id, role=MessageRole.USER, content=question, mode=mode)
        )
        session.commit()

    rag_context: str | None = None
    if use_rag:
        on_stage("retrieval", "start")
        k = settings.followup.rag_top_k
        chunks = retriever.search(question, k=k)
        rag_context, _, _ = format_context(chunks, max_tokens=k * settings.rag.chunk_max_tokens)
        on_stage("retrieval", "done")

    messages = _fit(
        lambda kept: build_followup_messages(
            summary, case_summary, kept, question, rag_context, max_exchanges=len(kept)
        ),
        history,
        settings,
    )
    params = {
        "temperature": settings.llm.temperature,
        "reasoning_effort": settings.llm.reasoning_effort,
        "seed": FOLLOWUP_SEED,
        "max_completion_tokens": settings.followup.max_completion_tokens,
    }
    on_stage("llm", "start")
    parts: list[str] = []
    for fragment in llm.stream_chat(
        messages, model=settings.llm.analysis_model, params=params, purpose="followup"
    ):
        parts.append(fragment)
        on_token(fragment)
    on_stage("llm", "done")

    with session_factory() as session:
        answer = Message(
            conversation_id=case_id,
            role=MessageRole.ASSISTANT,
            content="".join(parts),
            mode=mode,
        )
        session.add(answer)
        session.commit()
        return answer.id
