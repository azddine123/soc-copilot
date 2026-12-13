"""Modèles SQLAlchemy : le schéma PostgreSQL du copilote (cadrage § 5.14).

Conventions :

- clé primaire ``id`` en UUID, générée côté Python (uuid4) ;
- dates en ``timestamptz`` ; ``created_at`` est rempli par PostgreSQL ;
- documents JSON en JSONB, listes de chaînes en ARRAY ;
- énumérations stockées par leur **valeur** dans un VARCHAR protégé par une contrainte CHECK,
  plus simple à faire évoluer qu'un type ENUM natif de PostgreSQL ;
- noms de contraintes et d'index imposés par ``NAMING_CONVENTION``, ce qui rend les migrations
  Alembic stables et lisibles.

Les relations ORM (``relationship``) seront ajoutées quand une phase en aura besoin.
"""

import uuid
from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    MetaData,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Base déclarative commune ; impose la convention de nommage des contraintes."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


# --- Énumérations ---------------------------------------------------------------------------


class CaseOrigin(StrEnum):
    """Origine d'un cas : interface, campagne d'évaluation ou scénario de démo."""

    UI = "ui"
    EVALUATION = "evaluation"
    DEMO = "demo"


class CaseStatus(StrEnum):
    """Cycle de vie d'un cas."""

    OPEN = "open"
    ANALYZED = "analyzed"
    VALIDATED = "validated"
    FALSE_POSITIVE = "false_positive"
    CLOSED = "closed"


class Severity(StrEnum):
    """Sévérité d'un incident (vocabulaire SOC)."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class MessageRole(StrEnum):
    """Auteur d'un message de la conversation."""

    USER = "user"
    ASSISTANT = "assistant"
    SYSTEM = "system"


class AnalysisMode(StrEnum):
    """Les deux modes comparés : LLM seul (A) et LLM augmenté par RAG (B)."""

    LLM = "llm"
    RAG = "rag"


class SourceFormat(StrEnum):
    """Format d'un fichier importé ou d'une alerte collée."""

    JSON = "json"
    JSONL = "jsonl"
    CSV = "csv"
    EVTX = "evtx"
    ECS_NDJSON = "ecs_ndjson"
    WAZUH_ALERTS = "wazuh_alerts"
    PASTE_JSON = "paste_json"
    PASTE_XML = "paste_xml"
    PASTE_TEXT = "paste_text"


class SigmaLevel(StrEnum):
    """Niveau d'une règle Sigma."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ReportStatus(StrEnum):
    """Issue d'une analyse : rapport valide, sortie invalide après relance, ou erreur d'API."""

    OK = "ok"
    INVALID = "invalid"
    ERROR = "error"


class LLMCallPurpose(StrEnum):
    """Raison d'un appel à une API d'IA (le garde-fou « guard » sert l'idée bonus n° 1)."""

    ANALYSIS = "analysis"
    FOLLOWUP = "followup"
    EMBEDDING = "embedding"
    JUDGE = "judge"
    GUARD = "guard"


class LLMCallStatus(StrEnum):
    """Issue d'un appel à une API d'IA."""

    OK = "ok"
    ERROR = "error"


class FeedbackAction(StrEnum):
    """Décision de l'analyste sur un rapport."""

    VALIDATED = "validated"
    FALSE_POSITIVE = "false_positive"


class EvalCorpus(StrEnum):
    """Corpus d'évaluation (cadrage § 6.1 : C1 à C4)."""

    MORDOR = "mordor"
    EVTX = "evtx"
    BENIGN = "benign"
    INJECTION = "injection"


class Verdict(StrEnum):
    """Verdict de triage (vocabulaire SOC)."""

    TP = "TP"
    FP = "FP"
    BTP = "BTP"
    UNDETERMINED = "Undetermined"


class AnnotationSource(StrEnum):
    """Provenance de la vérité terrain d'un cas d'évaluation."""

    DATASET = "dataset"
    MANUAL = "manual"
    DERIVED = "derived"


class RunStatus(StrEnum):
    """État d'une campagne d'évaluation."""

    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"


class EvalItemStatus(StrEnum):
    """État d'un élément (cas × mode × k × répétition) d'une campagne."""

    PENDING = "pending"
    DONE = "done"
    FAILED = "failed"


class JudgeStatus(StrEnum):
    """État de la notation d'un élément par le juge."""

    PENDING = "pending"
    DONE = "done"
    FAILED = "failed"
    SKIPPED = "skipped"


def _str_enum(enum_cls: type[StrEnum], name: str) -> Enum:
    """Énumération stockée par valeur dans un VARCHAR protégé par une contrainte CHECK."""
    return Enum(
        enum_cls,
        name=name,
        native_enum=False,
        create_constraint=True,
        length=32,
        values_callable=lambda members: [member.value for member in members],
        validate_strings=True,
    )


# --- Colonnes communes ----------------------------------------------------------------------


class UUIDPrimaryKeyMixin:
    """Clé primaire UUID générée côté Python."""

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)


class CreatedAtMixin:
    """Date de création, remplie par PostgreSQL."""

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class UpdatedAtMixin:
    """Date de dernière modification, mise à jour à chaque écriture par l'ORM."""

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


# --- Cas, conversation et données importées -------------------------------------------------


class Conversation(UUIDPrimaryKeyMixin, CreatedAtMixin, UpdatedAtMixin, Base):
    """Un cas d'investigation : un import (fichiers ou alerte collée) et sa conversation."""

    __tablename__ = "conversations"
    __table_args__ = (Index("ix_conversations_created_at", "created_at"),)

    title: Mapped[str] = mapped_column(String(200), default="Nouvelle investigation")
    origin: Mapped[CaseOrigin] = mapped_column(
        _str_enum(CaseOrigin, "case_origin"), default=CaseOrigin.UI
    )
    status: Mapped[CaseStatus] = mapped_column(
        _str_enum(CaseStatus, "case_status"), default=CaseStatus.OPEN
    )
    severity: Mapped[Severity | None] = mapped_column(_str_enum(Severity, "severity"))
    # Résumé déterministe du cas (période, hôtes, comptes, détections), sans titre de règle.
    case_summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    # Empreinte du résumé et des lignes envoyées au LLM : un cas d'évaluation n'est réutilisé
    # que si sa sélection est identique (revue I5).
    selection_hash: Mapped[str | None] = mapped_column(String(64))


class Message(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Un message du fil de conversation (question, réponse ou rapport)."""

    __tablename__ = "messages"

    conversation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("conversations.id", ondelete="CASCADE"), index=True
    )
    role: Mapped[MessageRole] = mapped_column(_str_enum(MessageRole, "message_role"))
    content: Mapped[str] = mapped_column(Text, default="")
    mode: Mapped[AnalysisMode | None] = mapped_column(_str_enum(AnalysisMode, "analysis_mode"))
    report_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("reports.id", ondelete="SET NULL")
    )


class SourceFile(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Un fichier importé, ou une alerte collée ; son nom n'est jamais envoyé au LLM."""

    __tablename__ = "source_files"
    __table_args__ = (CheckConstraint("size_bytes >= 0", name="size_bytes_non_negative"),)

    conversation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("conversations.id", ondelete="CASCADE"), index=True
    )
    filename: Mapped[str] = mapped_column(String(255))
    file_format: Mapped[SourceFormat] = mapped_column(_str_enum(SourceFormat, "source_format"))
    sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    event_count: Mapped[int] = mapped_column(default=0)


class Event(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Un événement normalisé, avec sa référence ``event_ref`` et son log brut intact."""

    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("conversation_id", "event_ref"),
        UniqueConstraint("conversation_id", "seq"),
        CheckConstraint("seq >= 1", name="seq_positive"),
        Index("ix_events_conversation_id_timestamp", "conversation_id", "timestamp"),
        Index("ix_events_conversation_id_host_name", "conversation_id", "host_name"),
    )

    conversation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("conversations.id", ondelete="CASCADE")
    )
    source_file_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("source_files.id", ondelete="CASCADE"), index=True
    )
    seq: Mapped[int]
    event_ref: Mapped[str] = mapped_column(String(16))
    timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    event_code: Mapped[str | None] = mapped_column(String(32))
    channel: Mapped[str | None] = mapped_column(String(128))
    host_name: Mapped[str | None] = mapped_column(String(255))
    user_name: Mapped[str | None] = mapped_column(String(255))
    process_entity_id: Mapped[str | None] = mapped_column(String(64))
    parent_entity_id: Mapped[str | None] = mapped_column(String(64))
    normalized: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    fields: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    raw: Mapped[str] = mapped_column(Text)
    selected: Mapped[bool] = mapped_column(default=False)
    # Nombre d'événements similaires repliés dans celui-ci lors de la sélection.
    duplicates: Mapped[int] = mapped_column(default=0, server_default=text("0"))


class Alert(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Une détection Sigma ; ses tags ATT&CK restent en base et ne vont jamais au LLM."""

    __tablename__ = "alerts"

    conversation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("conversations.id", ondelete="CASCADE"), index=True
    )
    rule_id: Mapped[str] = mapped_column(String(64))
    rule_title: Mapped[str] = mapped_column(Text)
    rule_level: Mapped[SigmaLevel] = mapped_column(_str_enum(SigmaLevel, "sigma_level"))
    attack_tags: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    event_refs: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)


# --- Appels d'API, rapports et sources ------------------------------------------------------


class LLMCall(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Cache et journal de tous les appels d'API (analyse, suivi, embedding, juge, garde-fou).

    Plusieurs tentatives échouées peuvent partager une clé de cache, mais une seule réponse
    réussie peut exister par clé : c'est l'index unique partiel ``uq_llm_calls_cache_key_ok``.
    """

    __tablename__ = "llm_calls"
    __table_args__ = (
        Index("ix_llm_calls_created_at", "created_at"),
        Index(
            "uq_llm_calls_cache_key_ok",
            "cache_key",
            unique=True,
            postgresql_where=text("status = 'ok'"),
        ),
    )

    cache_key: Mapped[str] = mapped_column(String(64))
    purpose: Mapped[LLMCallPurpose] = mapped_column(_str_enum(LLMCallPurpose, "llm_call_purpose"))
    provider: Mapped[str] = mapped_column(String(32))
    model: Mapped[str] = mapped_column(String(128))
    status: Mapped[LLMCallStatus] = mapped_column(_str_enum(LLMCallStatus, "llm_call_status"))
    request: Mapped[dict[str, Any]] = mapped_column(JSONB)
    response: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    http_status: Mapped[int | None]
    error: Mapped[str | None] = mapped_column(Text)
    prompt_tokens: Mapped[int | None]
    completion_tokens: Mapped[int | None]
    cached_tokens: Mapped[int | None]
    reasoning_tokens: Mapped[int | None]
    latency_ms: Mapped[int | None]
    server_latency_ms: Mapped[int | None]
    cost_usd_equivalent: Mapped[Decimal | None] = mapped_column(Numeric(12, 6))


class Report(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Le rapport d'un mode sur un cas, avec sa vérification et ses mesures."""

    __tablename__ = "reports"
    __table_args__ = (CheckConstraint("attempts >= 1", name="attempts_positive"),)

    conversation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("conversations.id", ondelete="CASCADE"), index=True
    )
    mode: Mapped[AnalysisMode] = mapped_column(_str_enum(AnalysisMode, "analysis_mode"))
    status: Mapped[ReportStatus] = mapped_column(_str_enum(ReportStatus, "report_status"))
    provider: Mapped[str] = mapped_column(String(32))
    model: Mapped[str] = mapped_column(String(128))
    prompt_version: Mapped[str] = mapped_column(String(32))
    prompt_hash: Mapped[str] = mapped_column(String(64))
    llm_call_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("llm_calls.id", ondelete="SET NULL")
    )
    output: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    verification: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    error: Mapped[str | None] = mapped_column(Text)
    attempts: Mapped[int] = mapped_column(default=1)
    prompt_tokens: Mapped[int] = mapped_column(default=0)
    completion_tokens: Mapped[int] = mapped_column(default=0)
    cached_tokens: Mapped[int] = mapped_column(default=0)
    reasoning_tokens: Mapped[int] = mapped_column(default=0)
    embedding_tokens: Mapped[int] = mapped_column(default=0)
    llm_latency_ms: Mapped[int | None]
    total_latency_ms: Mapped[int | None]
    cost_usd_equivalent: Mapped[Decimal] = mapped_column(Numeric(12, 6), default=Decimal(0))
    from_cache: Mapped[bool] = mapped_column(default=False)


class Retrieval(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Un document du top-k récupéré pour un rapport du mode RAG."""

    __tablename__ = "retrievals"
    __table_args__ = (
        UniqueConstraint("report_id", "rank"),
        CheckConstraint("rank >= 1", name="rank_positive"),
    )

    report_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("reports.id", ondelete="CASCADE"))
    rank: Mapped[int]
    chunk_id: Mapped[str] = mapped_column(String(128))
    doc_id: Mapped[str] = mapped_column(String(128))
    source: Mapped[str] = mapped_column(String(32))
    score: Mapped[float]
    excerpt: Mapped[str] = mapped_column(Text)
    # Vrai si l'extrait figurait dans le bloc [CONTEXTE RAG] du prompt (revue I6).
    in_context: Mapped[bool] = mapped_column(default=True, server_default=text("true"))


class AnalystFeedback(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Décision de l'analyste sur un rapport : verdict validé ou faux positif."""

    __tablename__ = "analyst_feedback"

    report_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("reports.id", ondelete="CASCADE"), index=True
    )
    action: Mapped[FeedbackAction] = mapped_column(_str_enum(FeedbackAction, "feedback_action"))
    comment: Mapped[str | None] = mapped_column(Text)


# --- Évaluation -----------------------------------------------------------------------------


class EvalCase(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Un cas d'évaluation et sa vérité terrain (identifiants ATT&CK remappés)."""

    __tablename__ = "eval_cases"

    corpus: Mapped[EvalCorpus] = mapped_column(_str_enum(EvalCorpus, "eval_corpus"))
    source_ref: Mapped[str] = mapped_column(String(255), unique=True)
    title: Mapped[str | None] = mapped_column(Text)
    expected_techniques: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    expected_tactics: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    expected_verdict: Mapped[Verdict | None] = mapped_column(_str_enum(Verdict, "verdict"))
    annotation_source: Mapped[AnnotationSource] = mapped_column(
        _str_enum(AnnotationSource, "annotation_source")
    )
    conversation_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("conversations.id", ondelete="SET NULL")
    )
    raw_labels: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)


class EvaluationRun(UUIDPrimaryKeyMixin, CreatedAtMixin, UpdatedAtMixin, Base):
    """Une campagne d'évaluation, avec sa configuration figée."""

    __tablename__ = "evaluation_runs"

    name: Mapped[str] = mapped_column(String(64), unique=True)
    config: Mapped[dict[str, Any]] = mapped_column(JSONB)
    git_commit: Mapped[str | None] = mapped_column(String(40))
    status: Mapped[RunStatus] = mapped_column(
        _str_enum(RunStatus, "run_status"), default=RunStatus.RUNNING
    )


class Evaluation(UUIDPrimaryKeyMixin, CreatedAtMixin, UpdatedAtMixin, Base):
    """Un élément de campagne : cas × mode × k × répétition, ses métriques et sa note."""

    __tablename__ = "evaluations"
    __table_args__ = (
        UniqueConstraint("run_id", "case_id", "mode", "rag_k", "repetition"),
        Index("ix_evaluations_run_id_status", "run_id", "status"),
        CheckConstraint("rag_k >= 0", name="rag_k_non_negative"),
        CheckConstraint("repetition >= 0", name="repetition_non_negative"),
    )

    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("evaluation_runs.id", ondelete="CASCADE"))
    case_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("eval_cases.id", ondelete="CASCADE"), index=True
    )
    mode: Mapped[AnalysisMode] = mapped_column(_str_enum(AnalysisMode, "analysis_mode"))
    rag_k: Mapped[int] = mapped_column(default=0)
    repetition: Mapped[int] = mapped_column(default=0)
    status: Mapped[EvalItemStatus] = mapped_column(
        _str_enum(EvalItemStatus, "eval_item_status"), default=EvalItemStatus.PENDING
    )
    report_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("reports.id", ondelete="SET NULL")
    )
    metrics: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    judge_status: Mapped[JudgeStatus] = mapped_column(
        _str_enum(JudgeStatus, "judge_status"), default=JudgeStatus.PENDING
    )
    judge_scores: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    error: Mapped[str | None] = mapped_column(Text)


class JudgeSource(StrEnum):
    """Auteur d'un jugement : le modèle juge ou l'humain (calibration, cadrage § 6.4)."""

    LLM = "llm"
    HUMAN = "human"


class Judgment(UUIDPrimaryKeyMixin, CreatedAtMixin, UpdatedAtMixin, Base):
    """Comparaison à l'aveugle des rapports A et B d'un cas (1ʳᵉ répétition), § 6.4.

    ``x_mode`` dit quel mode était présenté sous l'étiquette X : l'attribution est enregistrée,
    puis levée après le jugement. ``reversed`` marque les paires rejugées en ordre inversé
    (biais de position).
    """

    __tablename__ = "judgments"
    __table_args__ = (UniqueConstraint("run_id", "case_id", "source", "reversed"),)

    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("evaluation_runs.id", ondelete="CASCADE"))
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("eval_cases.id", ondelete="CASCADE"))
    source: Mapped[JudgeSource] = mapped_column(_str_enum(JudgeSource, "judge_source"))
    reversed: Mapped[bool] = mapped_column(default=False)
    x_mode: Mapped[AnalysisMode] = mapped_column(_str_enum(AnalysisMode, "analysis_mode"))
    status: Mapped[JudgeStatus] = mapped_column(
        _str_enum(JudgeStatus, "judge_status"), default=JudgeStatus.PENDING
    )
    scores: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    preference: Mapped[str | None] = mapped_column(String(8))  # X, Y ou tie
    justification: Mapped[str | None] = mapped_column(Text)
    llm_call_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("llm_calls.id", ondelete="SET NULL")
    )
    error: Mapped[str | None] = mapped_column(Text)
