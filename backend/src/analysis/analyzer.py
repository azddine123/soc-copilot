"""Point d'entrée unique de l'analyse : ``Analyzer.run(alert, use_rag)`` (cadrage § 5.2).

Étapes, identiques dans les deux modes sauf la première :

1. recherche documentaire (mode B seulement) : requête, top-k, contexte borné ;
2. prompt (``build_messages``) et contrôle du budget **avant** tout appel ;
3. appel du LLM en JSON strict ;
4. validation ``LLMOutput`` ; une seule relance si elle échoue (sortie tronquée, JSON
   invalide), avec ``attempt = 1`` et la **même** répétition ;
5. écrêtage aux limites du prompt ;
6. vérification des preuves (deux niveaux), graphe d'attaque, Kill Chain ;
7. écriture en base (``reports``, ``retrievals``, ``messages``) si le cas est enregistré.

Si l'anonymisation est active, le résumé, les lignes et la requête d'embedding sont
pseudonymisés ; la sortie du LLM est retraduite avant la vérification et le graphe.

Un quota journalier épuisé (Groq ou Gemini) n'est pas une erreur du cas : l'exception remonte,
pour que le runner s'arrête proprement et reprenne le lendemain.
"""

import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Literal, Protocol

from pydantic import ValidationError
from sqlalchemy.orm import Session

from src.analysis.case_alert import CaseAlert
from src.analysis.graph import build_graph
from src.analysis.verifier import CaseIndex, verify
from src.core.config import Settings
from src.ingestion.anonymizer import Pseudonymizer
from src.knowledge.embeddings import EmbeddingError, EmbeddingQuotaExhaustedError
from src.llm.cache import LLMResponse
from src.llm.groq_client import (
    DailyQuotaExceededError,
    GroqError,
    InvalidOutputError,
    LLMClient,
)
from src.llm.prompts import (
    PROMPT_VERSION,
    CaseView,
    PromptBudgetError,
    build_messages,
    check_budget,
    prompt_hash,
)
from src.llm.schemas import (
    IncidentReport,
    LLMOutput,
    clip_to_limits,
    kill_chain_phase,
    strict_json_schema,
)
from src.rag.query import build_query
from src.rag.retriever import RetrievedChunk, format_context
from src.storage.models import (
    AnalysisMode,
    CaseStatus,
    Conversation,
    Message,
    MessageRole,
    Report,
    ReportStatus,
    Retrieval,
    Severity,
)

logger = logging.getLogger(__name__)

PROVIDER = "groq"
SEED = 0  # graine de la première tentative ; la relance prend SEED + attempt (D54)
MAX_ATTEMPTS = 2  # une seule relance après une sortie invalide (§ 5.8)
Status = Literal["ok", "invalid", "error"]
StageCallback = Callable[[str, str], None]


class RetrieverLike(Protocol):
    """Ce que l'analyseur attend du retriever (``src.rag.retriever.Retriever``)."""

    last_embedding_tokens: int
    last_embedding_from_cache: bool

    def search(self, query: str) -> list[RetrievedChunk]:
        """Top-k de la base pour ``query``."""
        ...


@dataclass
class AnalysisResult:
    """Issue d'une analyse et ses mesures."""

    status: Status
    report: IncidentReport | None
    report_id: uuid.UUID | None
    retrieved: list[RetrievedChunk]
    metrics: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


def _map_strings(value: Any, transform: Callable[[str], str]) -> Any:  # noqa: ANN401 — JSON
    """Applique ``transform`` à toutes les chaînes d'une structure JSON."""
    if isinstance(value, str):
        return transform(value)
    if isinstance(value, list):
        return [_map_strings(item, transform) for item in value]
    if isinstance(value, dict):
        return {key: _map_strings(item, transform) for key, item in value.items()}
    return value


def _kill_chain(output: LLMOutput) -> dict[str, str | None]:
    """Phase de la Kill Chain de chaque technique (première tactique reconnue)."""
    phases: dict[str, str | None] = {}
    for technique in output.ttp_mapping:
        candidates = [t for t in technique.tactic.replace(";", ",").split(",") if t.strip()]
        phase = next((p for t in candidates if (p := kill_chain_phase(t))), None)
        phases[technique.technique_id] = phase
    return phases


class Analyzer:
    """Orchestrateur de l'analyse d'un cas, en mode LLM seul (A) ou LLM + RAG (B)."""

    def __init__(
        self,
        settings: Settings,
        llm: LLMClient,
        retriever: RetrieverLike | None,
        session_factory: Callable[[], Session] | None,
    ) -> None:
        self.settings = settings
        self.llm = llm
        self.retriever = retriever
        self.session_factory = session_factory
        if settings.anonymization.enabled and settings.anonymization_salt is None:
            msg = "Anonymisation active mais ANONYMIZATION_SALT absent de l'environnement."
            raise ValueError(msg)

    def params(self, attempt: int = 0) -> dict[str, Any]:
        """Paramètres d'appel, identiques dans les deux modes.

        La graine vaut ``SEED + attempt`` : à ``temperature = 0``, une relance avec la même
        graine renverrait souvent la même sortie invalide (constaté sur gpt-oss, D54).
        """
        llm = self.settings.llm
        return {
            "temperature": llm.temperature,
            "reasoning_effort": llm.reasoning_effort,
            "seed": SEED + attempt,
            "max_completion_tokens": llm.max_completion_tokens,
        }

    def _pseudonymizer(self, alert: CaseAlert) -> Pseudonymizer | None:
        salt = self.settings.anonymization_salt
        if not self.settings.anonymization.enabled or salt is None:
            return None
        pseudonymizer = Pseudonymizer(salt.get_secret_value().encode("utf-8"))
        pseudonymizer.learn(event.normalized for event in alert.events)
        return pseudonymizer

    def run(
        self,
        alert: CaseAlert,
        use_rag: bool,
        *,
        model: str | None = None,
        repetition: int = 0,
        on_stage: StageCallback | None = None,
    ) -> AnalysisResult:
        """Analyse un cas dans un mode.

        Args:
            alert: alerte consolidée du cas.
            use_rag: ``True`` pour le mode B (contexte documentaire), ``False`` pour le mode A.
            model: modèle à utiliser (``llm.dev_model`` en développement) ; par défaut, le
                modèle d'analyse.
            repetition: indice de répétition de variance (§ 6.5), qui entre dans la clé de cache.
            on_stage: rappel ``(étape, statut)`` pour suivre la progression (SSE, Phase 5a).

        Raises:
            DailyQuotaExceededError: quota Groq du jour épuisé.
            EmbeddingQuotaExhaustedError: quota Gemini du jour épuisé.
        """
        started = time.perf_counter()
        model = model or self.settings.llm.analysis_model
        mode = AnalysisMode.RAG if use_rag else AnalysisMode.LLM

        def stage(name: str, status: str) -> None:
            if on_stage is not None:
                on_stage(name, status)

        pseudonymizer = self._pseudonymizer(alert)
        view = alert.view
        if pseudonymizer is not None:
            # Chaîne par chaîne, et non sur le texte JSON : json.dumps échapperait les accents
            # (« \u00e9 ») et un nom comme « élodie » échapperait à la pseudonymisation.
            summary = _map_strings(view.summary, pseudonymizer.anonymize)
            view = CaseView(summary, [pseudonymizer.anonymize(line) for line in view.lines])

        metrics: dict[str, Any] = {
            "attempts": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "cached_tokens": 0,
            "reasoning_tokens": 0,
            "llm_latency_ms": 0,
            "server_latency_ms": 0,
            "cost_usd_equivalent": 0.0,
            "from_cache": True,
            "embedding_tokens": 0,
            "embedding_from_cache": None,
            "rag_tokens": 0,
            "context_chunks": 0,
            "prompt_hash": "",
        }
        retrieved: list[RetrievedChunk] = []
        responses: list[LLMResponse] = []

        def finish(
            status: Status, report: IncidentReport | None, error: str | None
        ) -> AnalysisResult:
            metrics["total_latency_ms"] = round((time.perf_counter() - started) * 1000)
            if not responses:
                metrics["from_cache"] = False
            if report is not None:
                report.metrics = metrics
            if error:
                logger.warning("Analyse %s (%s) : %s", status, mode.value, error)
            stage("storage", "start")
            report_id = self._persist(
                alert, mode, model, status, report, retrieved, responses, metrics, error
            )
            stage("storage", "done")
            return AnalysisResult(status, report, report_id, retrieved, metrics, error)

        # 1. Recherche documentaire (mode B seulement).
        rag_context: str | None = None
        if use_rag:
            if self.retriever is None:
                msg = "Mode RAG demandé sans retriever configuré."
                raise ValueError(msg)
            stage("retrieval", "start")
            query = build_query(view.lines, max_tokens=self.settings.rag.query_max_tokens)
            try:
                retrieved = self.retriever.search(query)
            except EmbeddingQuotaExhaustedError:
                raise
            except EmbeddingError as exc:
                return finish("error", None, f"Recherche documentaire impossible : {exc}")
            metrics["embedding_tokens"] = self.retriever.last_embedding_tokens
            metrics["embedding_from_cache"] = self.retriever.last_embedding_from_cache
            rag_context, rag_tokens, used = format_context(
                retrieved, max_tokens=self.settings.token_budget.rag_context
            )
            metrics["rag_tokens"], metrics["context_chunks"] = rag_tokens, used
            stage("retrieval", "done")

        # 2. Prompt et budget, vérifiés avant tout appel.
        stage("prompt", "start")
        messages = build_messages(view, rag_context)
        metrics["prompt_hash"] = prompt_hash(messages)
        try:
            check_budget(messages, self.settings, rag_tokens=metrics["rag_tokens"])
        except PromptBudgetError as exc:
            logger.error("Budget de tokens dépassé : bug à corriger (%s)", exc)
            return finish("error", None, str(exc))
        stage("prompt", "done")

        # 3 et 4. Appel du LLM et validation, avec une seule relance.
        schema = strict_json_schema()
        output: LLMOutput | None = None
        failure = ""
        for attempt in range(MAX_ATTEMPTS):
            stage("llm", "start")
            try:
                response = self.llm.chat(
                    messages,
                    model=model,
                    schema=schema,
                    params=self.params(attempt),
                    repetition=repetition,
                    attempt=attempt,
                )
            except DailyQuotaExceededError:
                raise
            except InvalidOutputError as exc:  # sortie refusée par le schéma : comme invalide
                metrics["attempts"] += 1
                failure = f"Sortie invalide (tentative {attempt + 1}) : {exc}"
                logger.warning("%s", failure)
                continue
            except GroqError as exc:
                return finish("error", None, str(exc))
            stage("llm", "done")
            responses.append(response)
            self._accumulate(metrics, response)
            try:
                output = LLMOutput.model_validate_json(response.content)
                break
            except ValidationError as exc:
                first = exc.errors()[0]["msg"] if exc.errors() else str(exc)
                failure = (
                    f"Sortie invalide (tentative {attempt + 1}, "
                    f"finish_reason={response.finish_reason}) : {first}"
                )
                logger.warning("%s", failure)
        if output is None:
            return finish("invalid", None, failure)

        # 5 et 6. Écrêtage, retraduction, vérification, graphe et Kill Chain. Une erreur ici
        # ne doit pas effacer un appel déjà payé : statut « error », appel rattaché au rapport.
        try:
            report = self._postprocess(alert, output, pseudonymizer, mode, model, metrics, stage)
        except Exception as exc:
            logger.exception("Post-traitement impossible")
            return finish(
                "error", None, f"Post-traitement impossible ({type(exc).__name__} : {exc})"
            )
        return finish("ok", report, None)

    def _postprocess(
        self,
        alert: CaseAlert,
        output: LLMOutput,
        pseudonymizer: Pseudonymizer | None,
        mode: AnalysisMode,
        model: str,
        metrics: dict[str, Any],
        stage: Callable[[str, str], None],
    ) -> IncidentReport:
        """Écrêtage, retraduction des pseudonymes, vérification, graphe et Kill Chain."""
        output, clipped = clip_to_limits(output)
        if pseudonymizer is not None:
            restored = _map_strings(output.model_dump(mode="json"), pseudonymizer.deanonymize)
            output = LLMOutput.model_validate(restored)
        stage("verification", "start")
        selected = set(alert.selected_refs)
        verification = verify(output, CaseIndex.from_events(alert.events), selected_refs=selected)
        verified_by_technique = verification.verified_refs_by_technique
        badges: dict[str, list[tuple[str, bool]]] = {}
        for item in verification.evidence:
            if item.event_ref and item.technique_id:
                verified = item.event_ref in verified_by_technique.get(item.technique_id, [])
                pair = (item.technique_id, verified)
                if pair not in badges.setdefault(item.event_ref, []):
                    badges[item.event_ref].append(pair)
        stage("verification", "done")
        stage("graph", "start")
        graph = build_graph(alert.events, focus_refs=selected, badges=badges)
        stage("graph", "done")

        return IncidentReport(
            output=output,
            case_id=alert.case_id,
            alert_source=alert.alert_source,
            mode=mode.value,
            model=model,
            prompt_version=PROMPT_VERSION,
            kill_chain=_kill_chain(output),
            process_tree=graph.process_tree,
            verification=verification.model_dump(mode="json"),
            metrics=metrics,
            clipped=clipped,
            graph={
                "nodes": graph.nodes,
                "edges": graph.edges,
                "main_path": graph.main_path,
            },
        )

    @staticmethod
    def _accumulate(metrics: dict[str, Any], response: LLMResponse) -> None:
        """Ajoute les mesures d'une tentative (les relances comptent dans le coût)."""
        metrics["attempts"] += 1
        metrics["prompt_tokens"] += response.prompt_tokens
        metrics["completion_tokens"] += response.completion_tokens
        metrics["cached_tokens"] += response.cached_tokens
        metrics["reasoning_tokens"] += response.reasoning_tokens
        metrics["llm_latency_ms"] += response.latency_ms
        metrics["server_latency_ms"] += response.server_latency_ms or 0
        metrics["cost_usd_equivalent"] += response.cost_usd_equivalent
        metrics["from_cache"] = metrics["from_cache"] and response.from_cache

    def _persist(
        self,
        alert: CaseAlert,
        mode: AnalysisMode,
        model: str,
        status: Status,
        report: IncidentReport | None,
        retrieved: list[RetrievedChunk],
        responses: list[LLMResponse],
        metrics: dict[str, Any],
        error: str | None,
    ) -> uuid.UUID | None:
        """Enregistre le rapport, ses sources et le message, si le cas est en base."""
        if self.session_factory is None or alert.case_id is None:
            return None
        row = Report(
            conversation_id=alert.case_id,
            mode=mode,
            status=ReportStatus(status),
            provider=PROVIDER,
            model=model,
            prompt_version=PROMPT_VERSION,
            prompt_hash=metrics["prompt_hash"],
            llm_call_id=responses[-1].call_id if responses else None,
            output=report.model_dump(mode="json") if report else None,
            verification=report.verification if report else None,
            error=error,
            attempts=max(1, metrics["attempts"]),
            prompt_tokens=metrics["prompt_tokens"],
            completion_tokens=metrics["completion_tokens"],
            cached_tokens=metrics["cached_tokens"],
            reasoning_tokens=metrics["reasoning_tokens"],
            embedding_tokens=metrics["embedding_tokens"],
            llm_latency_ms=metrics["llm_latency_ms"] or None,
            total_latency_ms=metrics["total_latency_ms"],
            cost_usd_equivalent=Decimal(str(round(metrics["cost_usd_equivalent"], 6))),
            from_cache=bool(metrics["from_cache"]),
        )
        with self.session_factory() as session:
            session.add(row)
            session.flush()
            session.add_all(
                Retrieval(
                    report_id=row.id,
                    rank=chunk.rank,
                    chunk_id=chunk.chunk_id[:128],
                    doc_id=chunk.doc_id[:128],
                    source=chunk.source[:32],
                    score=chunk.score,
                    excerpt=chunk.text,
                    in_context=chunk.rank <= metrics["context_chunks"],
                )
                for chunk in retrieved
            )
            if report is not None:
                session.add(
                    Message(
                        conversation_id=alert.case_id,
                        role=MessageRole.ASSISTANT,
                        content=report.output.executive_summary,
                        mode=mode,
                        report_id=row.id,
                    )
                )
                conversation = session.get(Conversation, alert.case_id)
                if conversation is not None:
                    conversation.status = CaseStatus.ANALYZED
                    conversation.severity = Severity(report.output.triage.severity)
            session.commit()
            return row.id
