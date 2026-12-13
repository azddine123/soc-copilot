"""Analyse un cas depuis la ligne de commande, en mode LLM seul, LLM + RAG, ou les deux.

Usage :
    backend/.venv/bin/python scripts/analyze_case.py FICHIER [FICHIER…] [--mode both] [--dev]

Importe le cas (comme ``make import``), l'enregistre, lance l'analyse et affiche le rapport
résumé, les statuts de vérification, les sources RAG et les tokens consommés. ``--dev`` utilise
``llm.dev_model`` (gpt-oss-20b), pour ne pas consommer le quota du modèle d'analyse.

Codes de sortie : 0 rapports valides, 1 erreur, 2 sortie invalide, 3 quota du jour atteint.
Prérequis : PostgreSQL et ChromaDB démarrés (``make up``), clés d'API dans ``.env``.
"""

import argparse
import logging
import sys
from pathlib import Path

from src.analysis.analyzer import AnalysisResult
from src.analysis.case_alert import CaseAlert
from src.analysis.factory import MissingApiKeyError, create_analyzer
from src.core.config import get_settings
from src.core.logging import configure_logging
from src.detection.sigma_engine import CompiledRuleset
from src.ingestion.parsers import IngestionError, parse_file
from src.knowledge.embeddings import EmbeddingQuotaExhaustedError
from src.llm.groq_client import DailyQuotaExceededError
from src.pipeline.case_import import prepare_case
from src.storage.database import get_session_factory
from src.storage.models import CaseOrigin
from src.storage.repository import save_case

logger = logging.getLogger("analyze_case")
EXIT_INVALID = 2
EXIT_QUOTA = 3
MODES = {"llm": [False], "rag": [True], "both": [False, True]}


def print_result(result: AnalysisResult, use_rag: bool) -> None:
    """Résumé lisible d'un rapport : triage, techniques, vérification, sources et coûts."""
    out = sys.stdout
    label = "B (LLM + RAG)" if use_rag else "A (LLM seul)"
    out.write(f"\n=== Mode {label} : {result.status} ===\n")
    if result.error:
        out.write(f"Erreur : {result.error}\n")
    report = result.report
    if report is not None:
        triage = report.output.triage
        out.write(
            f"Verdict {triage.verdict} · sévérité {triage.severity} · priorité "
            f"{triage.priority} · confiance {triage.confidence_score:.2f}\n"
        )
        out.write(f"Résumé : {report.output.executive_summary}\n")
        for technique in report.output.ttp_mapping:
            phase = report.kill_chain.get(technique.technique_id)
            out.write(
                f"  {technique.technique_id:<10} {technique.technique} "
                f"[{technique.tactic} → {phase}] — {len(technique.evidence)} preuve(s)\n"
            )
        out.write("Vérification (événements envoyés / cas entier) :\n")
        for category, levels in report.verification["rates"].items():
            selected, case = levels["selected"], levels["case"]
            if selected["total"]:
                out.write(
                    f"  {category:<14} {int(selected['total']):>2} élément(s) : "
                    f"{selected['verified_rate']:.0%} / {case['verified_rate']:.0%} vérifiés, "
                    f"{selected['supported_rate']:.0%} appuyés\n"
                )
        if report.clipped:
            out.write(f"Écrêtage : {report.clipped}\n")
        cited = [r.id for r in report.output.references]
        out.write(f"Références citées : {', '.join(cited) or '—'}\n")
    if result.retrieved:
        top = [chunk.doc_id for chunk in result.retrieved]
        out.write("Top-k : " + ", ".join(f"{c.doc_id} ({c.score:.2f})" for c in result.retrieved))
        out.write("\n")
        if report is not None:
            hits = [r.id for r in report.output.references if r.id in top]
            out.write(f"Références présentes dans le top-k : {', '.join(hits) or 'aucune'}\n")
    m = result.metrics
    out.write(
        f"Tokens : entrée {m.get('prompt_tokens', 0)} (cache {m.get('cached_tokens', 0)}), "
        f"sortie {m.get('completion_tokens', 0)} (raisonnement {m.get('reasoning_tokens', 0)}), "
        f"embedding {m.get('embedding_tokens', 0)} · tentatives {m.get('attempts', 0)}\n"
    )
    out.write(
        f"Latence : LLM {m.get('llm_latency_ms', 0)} ms (Groq {m.get('server_latency_ms', 0)} "
        f"ms), totale {m.get('total_latency_ms', 0)} ms · coût équivalent "
        f"{m.get('cost_usd_equivalent', 0):.6f} $ · cache {m.get('from_cache')}\n"
    )


def main() -> int:
    """Point d'entrée de la commande."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--mode", choices=sorted(MODES), default="both")
    parser.add_argument("--dev", action="store_true", help="modèle de développement")
    parser.add_argument("--repetition", type=int, default=0)
    args = parser.parse_args()

    settings = get_settings()
    configure_logging(settings.app.log_level)
    ruleset_path = settings.paths.data_dir / "processed" / "sigma_ruleset.json"
    ruleset = CompiledRuleset.load(ruleset_path) if ruleset_path.exists() else None
    try:
        sources = [
            source
            for path in args.files
            for source in parse_file(path.name, path.read_bytes(), settings.ingestion)
        ]
        prepared = prepare_case(sources, ruleset, settings)
    except IngestionError as exc:
        logger.error("Import refusé : %s", exc)
        return 1

    factory = get_session_factory()
    with factory() as session:
        title = ", ".join(path.name for path in args.files)
        case_id = save_case(session, prepared, title=title, origin=CaseOrigin.UI)
        session.commit()
    sys.stdout.write(f"Cas enregistré : {case_id} · {len(prepared.events)} événements, ")
    sys.stdout.write(f"{len(prepared.selection.selected)} envoyés au LLM\n")

    try:
        analyzer = create_analyzer(
            settings, factory, with_rag="rag" in args.mode or args.mode == "both"
        )
    except MissingApiKeyError as exc:
        logger.error("%s", exc)
        return 1
    alert = CaseAlert.from_prepared(prepared, case_id)
    model = settings.llm.dev_model if args.dev else settings.llm.analysis_model
    code = 0
    for use_rag in MODES[args.mode]:
        try:
            result = analyzer.run(
                alert,
                use_rag,
                model=model,
                repetition=args.repetition,
                on_stage=lambda name, status: logger.info("Étape %s : %s", name, status),
            )
        except (DailyQuotaExceededError, EmbeddingQuotaExhaustedError) as exc:
            logger.error("Quota du jour atteint : %s", exc)
            return EXIT_QUOTA
        print_result(result, use_rag)
        if result.status == "invalid":
            code = max(code, EXIT_INVALID)
        elif result.status == "error":
            code = 1
    return code


if __name__ == "__main__":
    sys.exit(main())
