"""Juge par paires, à l'aveugle (cadrage § 6.4, D50). La grille est dans ``prompts.py``.

- **Paire** : les rapports A et B d'un même cas (1ʳᵉ répétition), jugés dans un seul appel,
  sous les étiquettes neutres X et Y ; ``references`` est retiré des deux rapports.
- **Ordre** : tiré par l'empreinte SHA-256 de la campagne et du ``source_ref`` (reproductible) ;
  l'attribution est enregistrée (``judgments.x_mode``) puis levée par ``unblind``.
- **Cas montré au juge** : le résumé et les événements tels que le LLM les a vus, repris de la
  requête d'analyse ; le contexte RAG (titres de règles Sigma) n'y figure jamais.
- **Échantillon** : 36 C1, 18 C2 (niveau technique), 6 C3, stratifiés par tactique principale ;
  10 paires rejugées en ordre inversé (biais de position).
- **File reprenable** : ``run_queue`` s'arrête au quota du jour ; le lancement suivant reprend.
"""

import hashlib
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from src.evaluation.ground_truth import stratified_sample
from src.evaluation.stats import sign_test, weighted_kappa, wilcoxon_paired
from src.knowledge.attack import AttackCatalog
from src.llm.gemini_client import JudgeQuotaExhaustedError
from src.llm.prompts import (
    JUDGE_CASE_HEADER,
    JUDGE_EXPECTED_HEADER,
    JUDGE_REPORT_X,
    JUDGE_REPORT_Y,
    JUDGE_SYSTEM_PROMPT,
    RAG_HEADER,
    SUMMARY_HEADER,
)
from src.storage.models import (
    AnalysisMode,
    EvalCase,
    EvalItemStatus,
    Evaluation,
    EvaluationRun,
    JudgeSource,
    JudgeStatus,
    Judgment,
    LLMCall,
    LLMCallPurpose,
    Report,
    ReportStatus,
)

logger = logging.getLogger(__name__)

CRITERIA = ("summary", "hypotheses", "recommendations")
SAMPLE_SIZES = {"mordor": 36, "evtx": 18, "benign": 6}
REVERSED_PAIRS = 10
CALIBRATION_PAIRS = 20
Mode = Literal["llm", "rag"]


class _Scores(BaseModel):
    model_config = ConfigDict(extra="forbid")
    summary: int = Field(ge=1, le=5)
    hypotheses: int = Field(ge=1, le=5)
    recommendations: int = Field(ge=1, le=5)


class JudgeVerdict(BaseModel):
    """Sortie du juge, revalidée de notre côté."""

    model_config = ConfigDict(extra="forbid")
    x: _Scores
    y: _Scores
    preference: Literal["X", "Y", "tie"]
    justification: str


@dataclass(frozen=True)
class SampleCase:
    """Ce qu'il faut d'un cas pour le tirage de l'échantillon."""

    source_ref: str
    corpus: str
    techniques: list[str]
    tactics: list[str]


@dataclass(frozen=True)
class JudgeTask:
    """Un jugement en attente."""

    judgment_id: Any
    source_ref: str


def _digest(*parts: str) -> str:
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def x_mode_for(run_name: str, source_ref: str, *, reversed: bool = False) -> Mode:
    """Mode présenté sous l'étiquette X (inversé pour les paires rejugées)."""
    first: Mode = "llm" if int(_digest(run_name, source_ref)[:8], 16) % 2 == 0 else "rag"
    if reversed:
        return "rag" if first == "llm" else "llm"
    return first


def strip_references(output: dict[str, Any]) -> dict[str, Any]:
    """Copie du rapport sans le bloc ``references`` (aveuglement partiel, § 6.4)."""
    return {key: value for key, value in output.items() if key != "references"}


def case_block(request: dict[str, Any]) -> str:
    """Résumé et événements du cas, repris de la requête d'analyse, sans contexte RAG."""
    messages = (request.get("body") or {}).get("messages") or []
    user = next((m["content"] for m in messages if m.get("role") == "user"), "")
    if SUMMARY_HEADER not in user:
        raise ValueError("Requête d'analyse sans bloc du cas")
    block = user[user.index(SUMMARY_HEADER) :]
    if RAG_HEADER in block:
        raise ValueError("Bloc du cas inattendu : contexte RAG présent")
    return block


def judge_messages(
    case_text: str,
    expected: list[tuple[str, str]],
    report_x: dict[str, Any],
    report_y: dict[str, Any],
) -> list[dict[str, str]]:
    """Messages ``[system, user]`` d'un jugement."""
    techniques = "\n".join(f"- {tid} {name}".rstrip() for tid, name in expected) or "(aucune)"

    def dump(report: dict[str, Any]) -> str:
        return json.dumps(strip_references(report), ensure_ascii=False, indent=1)

    user = (
        f"{JUDGE_CASE_HEADER}\n{case_text}\n\n{JUDGE_EXPECTED_HEADER}\n{techniques}\n\n"
        f"{JUDGE_REPORT_X}\n{dump(report_x)}\n\n{JUDGE_REPORT_Y}\n{dump(report_y)}"
    )
    return [{"role": "system", "content": JUDGE_SYSTEM_PROMPT}, {"role": "user", "content": user}]


def parse_verdict(text: str) -> JudgeVerdict:
    """Sortie du juge validée ; ``ValueError`` si elle ne respecte pas la grille."""
    try:
        return JudgeVerdict.model_validate_json(text)
    except ValidationError as exc:
        raise ValueError(f"Sortie du juge invalide : {exc.error_count()} erreur(s)") from None


def unblind(verdict: JudgeVerdict, *, x_mode: str) -> dict[str, Any]:
    """Lève l'aveuglement : notes et vainqueur par mode."""
    y_mode = "rag" if x_mode == "llm" else "llm"
    winner = {"X": x_mode, "Y": y_mode, "tie": "tie"}[verdict.preference]
    return {
        x_mode: verdict.x.model_dump(),
        y_mode: verdict.y.model_dump(),
        "winner": winner,
    }


def judge_sample(cases: list[SampleCase], sizes: dict[str, int] | None = None) -> list[str]:
    """Sous-échantillon stratifié (corpus, puis tactique principale), déterministe."""
    sizes = sizes or SAMPLE_SIZES
    picked: list[str] = []
    for corpus, size in sizes.items():
        rows = [
            {"source_ref": c.source_ref, "tactic": c.tactics[0] if c.tactics else "none"}
            for c in cases
            if c.corpus == corpus and (corpus != "evtx" or c.techniques)
        ]
        picked += [row["source_ref"] for row in stratified_sample(rows, "tactic", size)]
    return sorted(picked)


def reversed_refs(sample: list[str], count: int = REVERSED_PAIRS) -> list[str]:
    """Paires rejugées en ordre inversé : les ``count`` premières par empreinte."""
    return sorted(sorted(sample, key=lambda ref: _digest("reverse", ref))[:count])


def calibration_refs(sample: list[str], count: int = CALIBRATION_PAIRS) -> list[str]:
    """Paires jugées par l'humain (calibration), tirées de l'échantillon du juge."""
    return sorted(sorted(sample, key=lambda ref: _digest("human", ref))[:count])


def run_queue(
    tasks: list[JudgeTask],
    call: Callable[[JudgeTask], Any],
    save: Callable[[JudgeTask, Any], None],
    *,
    budget: int,
    on_error: Callable[[JudgeTask, Exception], None] | None = None,
) -> dict[str, Any]:
    """Traite les jugements en attente dans la limite de ``budget`` appels."""
    done = failed = 0
    stopped = False
    for index, task in enumerate(tasks):
        if done + failed >= budget:
            stopped = True
            return _progress(done, failed, len(tasks) - index, stopped)
        try:
            result = call(task)
        except JudgeQuotaExhaustedError as exc:
            logger.warning("Quota du juge atteint : file en pause (%s)", exc)
            return _progress(done, failed, len(tasks) - index, True)
        except Exception as exc:  # erreur propre à la paire : notée, on continue
            failed += 1
            if on_error is not None:
                on_error(task, exc)
            continue
        save(task, result)
        done += 1
    return _progress(done, failed, 0, stopped)


def _progress(done: int, failed: int, pending: int, stopped: bool) -> dict[str, Any]:
    return {"done": done, "failed": failed, "pending": pending, "stopped_on_quota": stopped}


def judge_summary(
    main: dict[str, dict[str, Any]],
    swapped: dict[str, dict[str, Any]],
    human: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Taux de victoire de B, tests par critère, biais de position, accord avec l'humain."""
    wins = sum(1 for o in main.values() if o["winner"] == "rag")
    losses = sum(1 for o in main.values() if o["winner"] == "llm")
    refs = sorted(main)
    criteria = {
        name: {
            "llm_mean": _mean([main[r]["llm"][name] for r in refs]),
            "rag_mean": _mean([main[r]["rag"][name] for r in refs]),
            **wilcoxon_paired(
                [float(main[r]["llm"][name]) for r in refs],
                [float(main[r]["rag"][name]) for r in refs],
            ),
        }
        for name in CRITERIA
    }
    both = sorted(set(main) & set(swapped))
    consistent = sum(1 for r in both if main[r]["winner"] == swapped[r]["winner"])
    calibrated = sorted(set(main) & set(human))
    judge_scores = [main[r][m][c] for r in calibrated for m in ("llm", "rag") for c in CRITERIA]
    human_scores = [human[r][m][c] for r in calibrated for m in ("llm", "rag") for c in CRITERIA]
    agree = sum(1 for r in calibrated if main[r]["winner"] == human[r]["winner"])
    return {
        "pairs": len(main),
        "ties": len(main) - wins - losses,
        "sign_test": sign_test(wins, losses),
        "criteria": criteria,
        "position_consistency": {
            "pairs": len(both),
            "consistent": consistent,
            "rate": consistent / len(both) if both else None,
        },
        "calibration": {
            "pairs": len(calibrated),
            "weighted_kappa": (
                weighted_kappa(judge_scores, human_scores, range(1, 6)) if calibrated else None
            ),
            "preference_agreement": agree / len(calibrated) if calibrated else None,
        },
    }


def _mean(values: list[float]) -> float | None:
    return sum(values) / len(values) if values else None


# --- Base de données -------------------------------------------------------------------------


def _first_reports(session: Session, run: EvaluationRun) -> dict[str, dict[str, Report]]:
    """Rapports de la 1ʳᵉ répétition, par cas puis par mode."""
    rows = session.execute(
        select(EvalCase.source_ref, Evaluation.mode, Report)
        .join(EvalCase, EvalCase.id == Evaluation.case_id)
        .join(Report, Report.id == Evaluation.report_id)
        .where(
            Evaluation.run_id == run.id,
            Evaluation.repetition == 0,
            Evaluation.status == EvalItemStatus.DONE,
        )
    ).all()
    reports: dict[str, dict[str, Report]] = {}
    for source_ref, mode, report in rows:
        reports.setdefault(source_ref, {})[mode.value] = report
    return reports


def prepare_judgments(session: Session, run: EvaluationRun, *, sample: list[str] | None) -> int:
    """Crée les jugements (juge, paires inversées, calibration) qui n'existent pas encore.

    ``sample`` : les cas tirés ; ``None`` pour une campagne de développement, où tous les cas
    jugeables le sont.
    """
    cases = {c.source_ref: c for c in session.scalars(select(EvalCase))}
    reports = _first_reports(session, run)
    eligible = sorted(ref for ref, modes in reports.items() if {"llm", "rag"} <= set(modes))
    chosen = [ref for ref in (sample or eligible) if ref in cases]
    existing = {
        (j.case_id, j.source, j.reversed)
        for j in session.scalars(select(Judgment).where(Judgment.run_id == run.id))
    }
    wanted = [(ref, JudgeSource.LLM, False) for ref in chosen]
    wanted += [(ref, JudgeSource.LLM, True) for ref in reversed_refs(chosen)]
    wanted += [(ref, JudgeSource.HUMAN, False) for ref in calibration_refs(chosen)]
    created = 0
    for ref, source, is_reversed in wanted:
        case = cases[ref]
        if (case.id, source, is_reversed) in existing:
            continue
        modes = reports.get(ref, {})
        pair_ok = all(m in modes and modes[m].status == ReportStatus.OK for m in ("llm", "rag"))
        session.add(
            Judgment(
                run_id=run.id,
                case_id=case.id,
                source=source,
                reversed=is_reversed,
                x_mode=AnalysisMode(x_mode_for(run.name, ref, reversed=is_reversed)),
                status=JudgeStatus.PENDING if pair_ok else JudgeStatus.SKIPPED,
                error=None if pair_ok else "rapport A ou B absent ou invalide",
            )
        )
        created += 1
    session.commit()
    return created


def pair_messages(
    session: Session, judgment: Judgment, catalog: AttackCatalog
) -> list[dict[str, str]]:
    """Messages du jugement ``judgment`` (le même contenu pour le juge et pour l'humain)."""
    run = session.get(EvaluationRun, judgment.run_id)
    case = session.get(EvalCase, judgment.case_id)
    if run is None or case is None:
        raise ValueError("Jugement orphelin : campagne ou cas introuvable")
    reports = _first_reports(session, run)[case.source_ref]
    request_report = reports["llm"]
    call = session.get(LLMCall, request_report.llm_call_id) if request_report.llm_call_id else None
    if call is None:
        raise ValueError("Requête d'analyse introuvable pour le mode A")
    x_mode = judgment.x_mode.value
    y_mode = "rag" if x_mode == "llm" else "llm"
    expected = [(t, catalog.name(t)) for t in case.expected_techniques or []]
    return judge_messages(
        case_block(call.request),
        expected,
        (reports[x_mode].output or {}).get("output") or {},
        (reports[y_mode].output or {}).get("output") or {},
    )


def judge_calls_last_day(session: Session) -> int:
    """Appels au juge des dernières 24 heures (succès et échecs), pour le quota journalier."""
    since = func.now() - text("interval '1 day'")
    return (
        session.scalar(
            select(func.count())
            .select_from(LLMCall)
            .where(LLMCall.purpose == LLMCallPurpose.JUDGE, LLMCall.created_at > since)
        )
        or 0
    )


def outcomes(session: Session, run: EvaluationRun) -> dict[str, dict[str, dict[str, Any]]]:
    """Jugements terminés, aveuglement levé : ``main``, ``swapped`` et ``human``."""
    result: dict[str, dict[str, dict[str, Any]]] = {"main": {}, "swapped": {}, "human": {}}
    rows = session.execute(
        select(Judgment, EvalCase.source_ref)
        .join(EvalCase, EvalCase.id == Judgment.case_id)
        .where(Judgment.run_id == run.id, Judgment.status == JudgeStatus.DONE)
    ).all()
    for judgment, ref in rows:
        verdict = JudgeVerdict.model_validate(
            {**(judgment.scores or {}), "preference": judgment.preference, "justification": ""}
        )
        key = (
            "human"
            if judgment.source == JudgeSource.HUMAN
            else ("swapped" if judgment.reversed else "main")
        )
        result[key][ref] = unblind(verdict, x_mode=judgment.x_mode.value)
    return result
