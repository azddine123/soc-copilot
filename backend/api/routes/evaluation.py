"""Routes de l'évaluation : campagnes, résumé, cas, exports et calibration humaine (§ 6.4).

Tout est recalculé à la lecture depuis la base (aucun appel d'API). La calibration montre les
deux rapports sous X et Y, comme au juge : ni le mode, ni le ``source_ref`` ne sont envoyés.
"""

import csv
import io
import json
import uuid
from collections.abc import Callable
from dataclasses import asdict
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api.deps import get_attack_catalog, get_session_factory_dep, get_settings_dep
from src.core.config import Settings
from src.evaluation.aggregate import METRICS, summarize, summary_markdown, summary_rows
from src.evaluation.campaign import read_kb_ids, score_run
from src.evaluation.judge import JudgeVerdict, judge_summary, outcomes, pair_messages
from src.knowledge.attack import AttackCatalog
from src.llm.prompts import JUDGE_EXPECTED_HEADER, JUDGE_REPORT_X, JUDGE_REPORT_Y
from src.storage.models import (
    EvalItemStatus,
    Evaluation,
    EvaluationRun,
    JudgeSource,
    JudgeStatus,
    Judgment,
)

router = APIRouter(prefix="/api/evaluation", tags=["évaluation"])

NOT_FOUND = "Campagne introuvable."
SessionFactory = Annotated[Callable[[], Session], Depends(get_session_factory_dep)]
SettingsDep = Annotated[Settings, Depends(get_settings_dep)]
CatalogDep = Annotated[AttackCatalog, Depends(get_attack_catalog)]


class RunItem(BaseModel):
    """Une campagne dans la liste."""

    id: uuid.UUID
    name: str
    official: bool
    label: str
    status: str
    created_at: str
    counts: dict[str, int]
    judgments_done: int


class CalibrationPair(BaseModel):
    """Paire à juger à l'aveugle par l'humain."""

    judgment_id: uuid.UUID
    remaining: int
    total: int
    case_text: str
    expected: list[str]
    report_x: dict[str, Any]
    report_y: dict[str, Any]


def _label(official: bool) -> str:
    return "campagne officielle" if official else "campagne de développement"


def _run_or_404(session: Session, run_id: uuid.UUID) -> EvaluationRun:
    run = session.get(EvaluationRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    return run


@router.get("/runs")
def list_runs(factory: SessionFactory) -> list[RunItem]:
    """Campagnes, de la plus récente à la plus ancienne."""
    with factory() as session:
        counts: dict[uuid.UUID, dict[str, int]] = {}
        for run_id, status, n in session.execute(
            select(Evaluation.run_id, Evaluation.status, func.count()).group_by(
                Evaluation.run_id, Evaluation.status
            )
        ):
            counts.setdefault(run_id, {s.value: 0 for s in EvalItemStatus})[status.value] = n
        judged = dict(
            session.execute(
                select(Judgment.run_id, func.count())
                .where(Judgment.status == JudgeStatus.DONE, Judgment.source == JudgeSource.LLM)
                .group_by(Judgment.run_id)
            ).all()
        )
        runs = session.scalars(select(EvaluationRun).order_by(EvaluationRun.created_at.desc()))
        return [
            RunItem(
                id=run.id,
                name=run.name,
                official=bool((run.config or {}).get("official")),
                label=_label(bool((run.config or {}).get("official"))),
                status=run.status.value,
                created_at=run.created_at.isoformat(),
                counts=counts.get(run.id, {s.value: 0 for s in EvalItemStatus}),
                judgments_done=judged.get(run.id, 0),
            )
            for run in runs
        ]


def _summary(
    session: Session, run: EvaluationRun, settings: Settings, catalog: AttackCatalog
) -> tuple[dict[str, Any], list[Any]]:
    items = score_run(session, run, catalog, read_kb_ids(settings))
    summary = summarize(items, run_name=run.name, official=bool((run.config or {}).get("official")))
    judged = outcomes(session, run)
    summary["judge"] = judge_summary(judged["main"], judged["swapped"], judged["human"])
    summary["metrics"] = [
        {"key": key, "label": label, "higher_is_better": higher} for key, label, higher in METRICS
    ]
    return summary, items


@router.get("/runs/{run_id}")
def run_summary(
    run_id: uuid.UUID, factory: SessionFactory, settings: SettingsDep, catalog: CatalogDep
) -> dict[str, Any]:
    """Résumé d'une campagne : métriques par mode, tests, matrice, galerie, juge."""
    with factory() as session:
        return _summary(session, _run_or_404(session, run_id), settings, catalog)[0]


@router.get("/runs/{run_id}/cases")
def run_cases(
    run_id: uuid.UUID, factory: SessionFactory, settings: SettingsDep, catalog: CatalogDep
) -> list[dict[str, Any]]:
    """Métriques de chaque élément de la campagne."""
    with factory() as session:
        run = _run_or_404(session, run_id)
        return [asdict(i) for i in score_run(session, run, catalog, read_kb_ids(settings))]


@router.get("/runs/{run_id}/export")
def export_run(
    run_id: uuid.UUID,
    factory: SessionFactory,
    settings: SettingsDep,
    catalog: CatalogDep,
    format: Annotated[Literal["csv", "md"], Query()] = "csv",
) -> Response:
    """Tableau comparatif à télécharger (CSV ou Markdown)."""
    with factory() as session:
        run = _run_or_404(session, run_id)
        summary, _ = _summary(session, run, settings, catalog)
    if format == "md":
        body, media = summary_markdown(summary), "text/markdown; charset=utf-8"
    else:
        rows = summary_rows(summary)
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
        body, media = buffer.getvalue(), "text/csv; charset=utf-8"
    filename = f"evaluation-{run.name}.{format}"
    return Response(
        content=body,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _human_pending(session: Session, run_id: uuid.UUID) -> list[Judgment]:
    return list(
        session.scalars(
            select(Judgment)
            .where(
                Judgment.run_id == run_id,
                Judgment.source == JudgeSource.HUMAN,
                Judgment.status == JudgeStatus.PENDING,
            )
            .order_by(Judgment.id)
        )
    )


@router.get("/calibration/next")
def next_calibration(
    run: uuid.UUID, factory: SessionFactory, catalog: CatalogDep
) -> CalibrationPair | None:
    """Prochaine paire à juger par l'humain, ou ``null`` s'il n'en reste aucune."""
    with factory() as session:
        _run_or_404(session, run)
        pending = _human_pending(session, run)
        if not pending:
            return None
        total = session.scalar(
            select(func.count())
            .select_from(Judgment)
            .where(
                Judgment.run_id == run,
                Judgment.source == JudgeSource.HUMAN,
                Judgment.status != JudgeStatus.SKIPPED,
            )
        )
        judgment = pending[0]
        user = pair_messages(session, judgment, catalog)[1]["content"]
    case_part, _, rest = user.partition(f"\n\n{JUDGE_EXPECTED_HEADER}\n")
    expected_part, _, reports = rest.partition(f"\n\n{JUDGE_REPORT_X}\n")
    report_x, _, report_y = reports.partition(f"\n\n{JUDGE_REPORT_Y}\n")
    return CalibrationPair(
        judgment_id=judgment.id,
        remaining=len(pending),
        total=total or 0,
        case_text=case_part.split("\n", 1)[1],
        expected=[line.removeprefix("- ") for line in expected_part.splitlines() if line],
        report_x=json.loads(report_x),
        report_y=json.loads(report_y),
    )


@router.post("/calibration/{judgment_id}")
def save_calibration(
    judgment_id: uuid.UUID, body: JudgeVerdict, factory: SessionFactory
) -> dict[str, str]:
    """Enregistre le jugement de l'humain (grille du juge)."""
    with factory() as session:
        judgment = session.get(Judgment, judgment_id)
        if judgment is None or judgment.source != JudgeSource.HUMAN:
            raise HTTPException(status_code=404, detail="Paire de calibration introuvable.")
        if judgment.status != JudgeStatus.PENDING:
            raise HTTPException(status_code=409, detail="Cette paire a déjà été jugée.")
        judgment.scores = {"x": body.x.model_dump(), "y": body.y.model_dump()}
        judgment.preference = body.preference
        judgment.justification = body.justification
        judgment.status = JudgeStatus.DONE
        session.commit()
    return {"status": "done"}
