"""Lecture d'une campagne en base et calcul de ses métriques, sans aucun appel d'API.

Les identifiants de la base de connaissances (validité des références Sigma et playbook) sont
lus dans ``data/processed/kb_doc_ids.json``, écrit par ``scripts/evaluation_report.py`` depuis
les sources brutes : le conteneur du backend n'a pas les outils de préparation (pypdf).
"""

import json
from functools import cache
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from src.core.config import Settings
from src.evaluation.aggregate import ScoredItem, flatten
from src.evaluation.metrics import CaseTruth, Retrieved, score_item
from src.knowledge.attack import AttackCatalog
from src.knowledge.catalog import kb_version
from src.storage.models import EvalCase, Evaluation, EvaluationRun, Report, Retrieval

_KB_SOURCES = {"attack": "mitre", "sigma": "sigma", "playbook": "playbook"}


def kb_ids_path(settings: Settings) -> Path:
    """Fichier des identifiants de la base de connaissances."""
    return settings.paths.data_dir / "processed" / "kb_doc_ids.json"


def write_kb_ids(settings: Settings) -> Path:
    """Écrit les identifiants des documents de la base (outil de préparation)."""
    from src.knowledge.catalog import load_documents

    ids: dict[str, list[str]] = {name: [] for name in _KB_SOURCES.values()}
    for document in load_documents(settings):
        ids[_KB_SOURCES[document.source]].append(document.doc_id)
    path = kb_ids_path(settings)
    payload = {"kb_version": kb_version(settings), **{k: sorted(v) for k, v in ids.items()}}
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
    return path


def read_kb_ids(settings: Settings) -> dict[str, set[str]]:
    """Identifiants de la base ; vide si le fichier manque ou date d'une autre version."""
    path = kb_ids_path(settings)
    if not path.exists():
        return {}
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("kb_version") != kb_version(settings):
        return {}
    return {name: set(payload.get(name, [])) for name in _KB_SOURCES.values()}


@cache
def _catalog(path: Path) -> AttackCatalog:
    return AttackCatalog.from_stix(path)


def attack_catalog(settings: Settings) -> AttackCatalog:
    """Catalogue ATT&CK de la version figée (chargé une seule fois)."""
    raw = settings.paths.data_dir / "raw" / "attack"
    return _catalog(raw / f"enterprise-attack-{settings.knowledge.attack_version}.json")


def truth_of(case: EvalCase) -> CaseTruth:
    """Vérité terrain d'un cas d'évaluation."""
    labels = case.raw_labels or {}
    return CaseTruth(
        corpus=case.corpus.value,
        techniques=list(case.expected_techniques or []),
        tactics=list(case.expected_tactics or []),
        expected_verdict=case.expected_verdict.value if case.expected_verdict else None,
        accepted_verdicts=list(labels.get("accepted_verdicts") or []),
        simulation_artifact=bool(labels.get("simulation_artifact")),
    )


def _cost(report: Report, item_metrics: dict[str, Any]) -> dict[str, Any]:
    return {
        "prompt_tokens": report.prompt_tokens,
        "completion_tokens": report.completion_tokens,
        "cached_tokens": report.cached_tokens,
        "reasoning_tokens": report.reasoning_tokens,
        "server_latency_ms": item_metrics.get("server_latency_ms"),
        "total_latency_ms": report.total_latency_ms,
        "cost_usd_equivalent": float(report.cost_usd_equivalent or 0),
        "from_cache": report.from_cache,
    }


def score_run(
    session: Session,
    run: EvaluationRun,
    catalog: AttackCatalog,
    kb_ids: dict[str, set[str]],
) -> list[ScoredItem]:
    """Tous les éléments d'une campagne, notés."""
    rows = session.execute(
        select(Evaluation, EvalCase, Report)
        .join(EvalCase, EvalCase.id == Evaluation.case_id)
        .outerjoin(Report, Report.id == Evaluation.report_id)
        .where(Evaluation.run_id == run.id)
        .order_by(EvalCase.source_ref, Evaluation.mode, Evaluation.repetition)
    ).all()
    report_ids = [report.id for _, _, report in rows if report is not None]
    retrieved: dict[Any, list[Retrieved]] = {}
    if report_ids:
        for r in session.scalars(select(Retrieval).where(Retrieval.report_id.in_(report_ids))):
            retrieved.setdefault(r.report_id, []).append(
                Retrieved(doc_id=r.doc_id, source=r.source, rank=r.rank, in_context=r.in_context)
            )
    items = []
    for evaluation, case, report in rows:
        truth = truth_of(case)
        scores = None
        output: dict[str, Any] | None = None
        if report is not None:
            output = (report.output or {}).get("output")
            rag = evaluation.mode.value == "rag"
            scores = score_item(
                output=output,
                status=report.status.value,
                attempts=report.attempts,
                verification=report.verification,
                truth=truth,
                catalog=catalog,
                kb_ids=kb_ids,
                retrieved=retrieved.get(report.id, []) if rag else None,
                cost=_cost(report, evaluation.metrics or {}),
            )
        flat, counts = flatten(
            scores, has_techniques=bool(truth.techniques), has_tactics=bool(truth.tactics)
        )
        verdict = (scores or {}).get("verdict") or {}
        items.append(
            ScoredItem(
                source_ref=case.source_ref,
                corpus=truth.corpus,
                mode=evaluation.mode.value,
                repetition=evaluation.repetition,
                status=evaluation.status.value,
                artifact=truth.simulation_artifact,
                metrics=flat,
                counts=counts,
                verdict_expected=verdict.get("expected")
                or ("benign" if truth.benign else truth.expected_verdict or "TP"),
                verdict_predicted=verdict.get("predicted"),
            )
        )
    return items
