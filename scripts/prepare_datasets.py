"""Prépare les corpus d'évaluation (cadrage § 6.1) à partir des sources de data/raw/.

Écrit dans data/processed/ :

- ``ground_truth.csv`` : C1 (Mordor, techniques remappées) et C2 (EVTX, tactiques) ;
- ``evtx_annotation.csv`` : pour chaque EVTX, les techniques *suggérées* par les tags des
  règles Sigma déclenchées, à valider à la main (colonne ``validated_techniques``) ;
- ``benign_candidates.csv`` : fenêtres de 5 minutes d'activité d'administration sans aucune
  détection, tirées du bruit de fond Mordor, à valider à la main (colonne ``validated``).

Les deux fichiers à valider ne sont écrits que s'ils n'existent pas (ou avec
``--regenerate-reviews``) : une fois remplis, leurs décisions sont fusionnées dans la vérité
terrain à chaque lancement (techniques C2 vérifiées contre ATT&CK, cas bénins C3).

Usage : backend/.venv/bin/python scripts/prepare_datasets.py [--skip-benign] [--load-db]
    [--regenerate-reviews]
"""

import argparse
import csv
import logging
import re
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml
from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert

from src.core.config import Settings, get_settings
from src.core.logging import configure_logging
from src.detection.sigma_engine import CompiledRuleset, run_rules
from src.evaluation.ground_truth import (
    GroundTruthCase,
    apply_evtx_annotations,
    benign_cases,
    benign_window_allowed,
    evtx_cases,
    exceeds_event_limit,
    mordor_case,
    read_csv,
    simulation_artifacts,
    stratified_sample,
)
from src.evaluation.ground_truth import write_csv as write_ground_truth
from src.ingestion.normalizer import event_timestamp, normalize
from src.ingestion.parsers import IngestionError, RawRecord, parse_file
from src.knowledge.attack import AttackCatalog
from src.pipeline.case_import import prepare_case
from src.storage.database import get_session_factory
from src.storage.models import AnnotationSource, EvalCase, EvalCorpus, Verdict

logger = logging.getLogger("prepare_datasets")
_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
_WINDOW_SECONDS = 300
_BENIGN_PER_DATASET = 5
_ANNOTATION_SIZE = 50


def _records(paths: list[Path], settings: Settings) -> list[RawRecord]:
    records: list[RawRecord] = []
    for path in paths:
        for source in parse_file(path.name, path.read_bytes(), settings.ingestion):
            records.extend(source.records)
    return records


def _flag_artifacts(
    cases: list[GroundTruthCase], raw: Path, ruleset: CompiledRuleset, settings: Settings
) -> None:
    """Marque les cas dont les lignes envoyées au LLM contiennent un ID ATT&CK (4b § 5.5)."""
    for case in cases:
        sources = [
            source
            for f in case.files
            for source in parse_file(Path(f).name, (raw / f).read_bytes(), settings.ingestion)
        ]
        found = simulation_artifacts(prepare_case(sources, ruleset, settings).selection.lines)
        if found:
            case.raw_labels["simulation_artifact"] = found
            logger.info("Artefact de simulation : %s (%s)", case.source_ref, ", ".join(found))


def _read_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _write_rows(path: Path, rows: list[dict[str, object]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]) if rows else ["empty"])
        writer.writeheader()
        writer.writerows(rows)
    logger.info("Écrit : %s (%d lignes)", path, len(rows))


def _annotation_rows(
    cases: list[GroundTruthCase],
    raw: Path,
    ruleset: CompiledRuleset,
    catalog: AttackCatalog,
    settings: Settings,
) -> list[dict[str, object]]:
    """50 fichiers EVTX tirés par tactique ; l'annotateur accepte ou corrige la suggestion."""
    strata = [{"source_ref": c.source_ref, "tactic": "|".join(c.tactics)} for c in cases]
    sampled = {row["source_ref"] for row in stratified_sample(strata, "tactic", _ANNOTATION_SIZE)}
    rows = []
    for case in (c for c in cases if c.source_ref in sampled):
        try:
            records = _records([raw / f for f in case.files], settings)
        except IngestionError as exc:
            logger.warning("%s illisible : %s", case.source_ref, exc)
            continue
        detections = run_rules(ruleset, [r.fields for r in records])
        suggested = []
        for detection in detections:
            for tag in detection.tags:
                match = _TAG.match(tag)
                remapped = catalog.remap(match.group(1).upper()) if match else None
                if remapped and remapped not in suggested:
                    suggested.append(remapped)
        rows.append(
            {
                "source_ref": case.source_ref,
                "tactic": "|".join(case.tactics),
                "events": len(records),
                "sigma_detections": len(detections),
                "suggested_techniques": "|".join(suggested),
                "rule_titles": " | ".join(d.title for d in detections[:8]),
                "decision": "",  # à remplir : accepte ou corrige
                "validated_techniques": "",  # si « corrige » : techniques retenues, séparées par |
                "notes": "",
            }
        )
    return rows


def _benign_rows(
    cases: list[GroundTruthCase], raw: Path, ruleset: CompiledRuleset, settings: Settings
) -> list[dict[str, object]]:
    """Candidats bénins (C3, option a validée par l'utilisateur).

    Fenêtres de 5 min avec des créations de processus, sur un hôte non impliqué dans une
    détection, ou à 30 min au moins de toute détection.
    """
    rows = []
    for case in cases:
        try:
            records = _records([raw / f for f in case.files], settings)
        except IngestionError as exc:
            logger.warning("%s illisible : %s", case.source_ref, exc)
            continue
        normalized = [normalize(r.fields) for r in records]
        moments = [event_timestamp(event) for event in normalized]
        detections_by_host: defaultdict[str, list[datetime]] = defaultdict(list)
        for detection in run_rules(ruleset, [r.fields for r in records]):
            for row in detection.rows:
                host, moment = normalized[row].get("host.name"), moments[row]
                if host and moment:
                    detections_by_host[host].append(moment)
        windows: defaultdict[tuple[str, int], list[int]] = defaultdict(list)
        for index, event in enumerate(normalized):
            if moments[index] and event.get("host.name"):
                slot = int(moments[index].timestamp()) // _WINDOW_SECONDS
                windows[(event["host.name"], slot)].append(index)
        candidates = []
        for (host, slot), members in windows.items():
            start = datetime.fromtimestamp(slot * _WINDOW_SECONDS, tz=UTC)
            end = start + timedelta(seconds=_WINDOW_SECONDS)
            created = [i for i in members if normalized[i].get("event.code") in {"1", "4688"}]
            if created and benign_window_allowed(host, start, end, detections_by_host):
                candidates.append((len(created), host, start, members, created))
        best = sorted(candidates, key=lambda c: (-c[0], c[1], c[2]))[:_BENIGN_PER_DATASET]
        for count, host, start, members, created in best:
            tools = Counter(
                normalized[i].get("process.executable", "?").rsplit("\\", 1)[-1].lower()
                for i in created
            )
            rows.append(
                {
                    "source_ref": case.source_ref,
                    "host": host,
                    "host_involved": "oui" if host in detections_by_host else "non",
                    "window_start": start.isoformat(),
                    "events": len(members),
                    "process_creations": count,
                    "tools": ", ".join(f"{t}×{n}" for t, n in tools.most_common(5)),
                    "sample_command_lines": " || ".join(
                        normalized[i].get("process.command_line", "")[:150] for i in created[:3]
                    ),
                    "validated": "",  # à remplir : oui pour retenir le cas
                }
            )
    return rows


def _load_db(cases: list[GroundTruthCase]) -> None:
    with get_session_factory()() as session:
        for case in cases:
            values = {
                "corpus": EvalCorpus(case.corpus),
                "source_ref": case.source_ref,
                "title": case.raw_labels.get("title"),
                "expected_techniques": case.techniques,
                "expected_tactics": case.tactics,
                "expected_verdict": (
                    Verdict(case.expected_verdict) if case.expected_verdict else None
                ),
                "annotation_source": AnnotationSource(case.annotation_source),
                "raw_labels": case.raw_labels,
            }
            statement = insert(EvalCase).values(**values)
            update = {k: statement.excluded[k] for k in values if k != "source_ref"}
            session.execute(
                statement.on_conflict_do_update(index_elements=["source_ref"], set_=update)
            )
        kept = [case.source_ref for case in cases]
        session.execute(delete(EvalCase).where(EvalCase.source_ref.not_in(kept)))
        session.commit()
    logger.info("eval_cases : %d cas chargés ou mis à jour", len(cases))


def main() -> int:
    """Construit la vérité terrain et les fichiers à valider à la main."""
    parser = argparse.ArgumentParser(description="Prépare les corpus d'évaluation.")
    parser.add_argument("--skip-benign", action="store_true")
    parser.add_argument("--load-db", action="store_true")
    parser.add_argument(
        "--regenerate-reviews",
        action="store_true",
        help="réécrit les fichiers à valider (efface les décisions déjà saisies)",
    )
    args = parser.parse_args()

    settings = get_settings()
    configure_logging(settings.app.log_level)
    raw = settings.paths.data_dir / "raw"
    processed = settings.paths.data_dir / "processed"
    catalog = AttackCatalog.from_stix(
        raw / "attack" / f"enterprise-attack-{settings.knowledge.attack_version}.json"
    )
    ruleset = CompiledRuleset.load(processed / "sigma_ruleset.json")

    mordor = []
    for meta in sorted((raw / "mordor" / "_metadata").glob("SDWIN-*.yaml")):
        case = mordor_case(yaml.safe_load(meta.read_text(encoding="utf-8")), catalog)
        if case and all((raw / f).exists() for f in case.files):
            try:  # un cas C1 doit pouvoir être importé tel quel (limites d'import comprises)
                total = len(_records([raw / f for f in case.files], settings))
            except IngestionError as exc:
                logger.warning("%s écarté de la vérité terrain : %s", case.source_ref, exc)
                continue
            reason = exceeds_event_limit(total, settings.ingestion.max_events)
            if reason:  # handoff 4b § 5.4 : il échouerait aussi en campagne
                logger.warning("%s écarté de la vérité terrain : %s", case.source_ref, reason)
                continue
            mordor.append(case)
    evtx = evtx_cases(raw / "evtx")

    # Fichiers à valider à la main : jamais réécrits sans --regenerate-reviews.
    annotation_path = processed / "evtx_annotation.csv"
    benign_path = processed / "benign_candidates.csv"
    if args.regenerate_reviews or not annotation_path.exists():
        _write_rows(annotation_path, _annotation_rows(evtx, raw, ruleset, catalog, settings))
    else:
        logger.info("Conservé (décisions saisies) : %s", annotation_path)
    if not args.skip_benign and (args.regenerate_reviews or not benign_path.exists()):
        _write_rows(benign_path, _benign_rows(mordor, raw, ruleset, settings))
    elif benign_path.exists():
        logger.info("Conservé (décisions saisies) : %s", benign_path)

    # Fusion des décisions validées.
    evtx, report = apply_evtx_annotations(evtx, _read_rows(annotation_path), catalog)
    logger.info("Annotations EVTX : %s", report.decisions)
    for source_ref, old_id, new_id in report.remapped:
        logger.info("  remappé : %s → %s (%s)", old_id, new_id, source_ref)
    for source_ref, unknown_id in report.unknown:
        logger.warning(
            "  ID inexistant ou obsolète dans ATT&CK, écarté : %s (%s)", unknown_id, source_ref
        )
    benign = benign_cases(_read_rows(benign_path), mordor, window_seconds=_WINDOW_SECONDS)
    _flag_artifacts(mordor + evtx, raw, ruleset, settings)

    ground_truth = processed / "ground_truth.csv"
    write_ground_truth(mordor + evtx + benign, ground_truth)
    logger.info(
        "Vérité terrain : %d cas Mordor (C1), %d cas EVTX (C2, dont %d au niveau technique), "
        "%d cas bénins (C3)",
        len(mordor),
        len(evtx),
        sum(1 for case in evtx if case.techniques),
        len(benign),
    )
    if args.load_db:
        _load_db(read_csv(ground_truth))
    return 0


if __name__ == "__main__":
    sys.exit(main())
