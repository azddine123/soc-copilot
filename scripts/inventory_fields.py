"""Inventaire des champs, par type d'événement, dans les cas d'évaluation (plan de la Phase 4b).

Usage :
    backend/.venv/bin/python scripts/inventory_fields.py [--out data/processed/field_inventory.csv]

Pour chaque couple (canal, EventID) des cas d'évaluation : nombre d'événements et de cas, puis,
champ par champ, la fréquence de présence (valeur non vide), la longueur médiane, la présence
dans la liste blanche de la vue compacte et un exemple tronqué. Périmètre : Mordor (C1),
l'échantillon EVTX de l'évaluation (D55) et les cas bénins (C3, restreints à leur hôte et à
leur fenêtre). Sert à étendre la liste blanche avec des noms lus, jamais devinés.

Les cas sont chargés un par un (7,5 Go de RAM) et rien n'est écrit en base. Sans règles Sigma :
seuls les champs comptent ici.
"""

import argparse
import csv
import logging
import sys
from collections import Counter, defaultdict
from pathlib import Path

from src.core.config import get_settings
from src.core.logging import configure_logging
from src.evaluation.case_loader import load_eval_case
from src.evaluation.ground_truth import read_csv
from src.evaluation.runner import evtx_sample
from src.ingestion.compact import WHITELIST
from src.storage.models import EvalCase, EvalCorpus

logger = logging.getLogger("inventory_fields")

EXAMPLE_CHARS = 80
_EMPTY = {"", "-"}


def eval_cases(ground_truth: Path) -> list[EvalCase]:
    """Cas du périmètre de l'évaluation, lus dans la vérité terrain (sans base)."""
    cases = [
        EvalCase(
            corpus=EvalCorpus(row.corpus),
            source_ref=row.source_ref,
            expected_techniques=row.techniques,
            expected_tactics=row.tactics,
            raw_labels=row.raw_labels,
        )
        for row in read_csv(ground_truth)
    ]
    by_corpus: defaultdict[EvalCorpus, list[EvalCase]] = defaultdict(list)
    for case in cases:
        by_corpus[case.corpus].append(case)
    return [
        *by_corpus[EvalCorpus.MORDOR],
        *evtx_sample(by_corpus[EvalCorpus.EVTX]),
        *by_corpus[EvalCorpus.BENIGN],
    ]


def _median(lengths: Counter[int]) -> int:
    total = sum(lengths.values())
    seen = 0
    for length in sorted(lengths):
        seen += lengths[length]
        if 2 * seen >= total:
            return length
    return 0


def main() -> int:
    """Point d'entrée de la commande."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    settings = get_settings()
    configure_logging(settings.app.log_level)
    processed = settings.paths.data_dir / "processed"
    out = args.out or processed / "field_inventory.csv"

    events_by_type: Counter[tuple[str, str]] = Counter()
    cases_by_type: defaultdict[tuple[str, str], set[str]] = defaultdict(set)
    present: Counter[tuple[str, str, str]] = Counter()
    lengths: defaultdict[tuple[str, str, str], Counter[int]] = defaultdict(Counter)
    example: dict[tuple[str, str, str], str] = {}

    cases = eval_cases(processed / "ground_truth.csv")
    for number, case in enumerate(cases, 1):
        try:
            alert = load_eval_case(case, settings, None, session_factory=None)
        except Exception as exc:  # un cas illisible ne doit pas arrêter l'inventaire
            logger.warning("%s : ignoré (%s)", case.source_ref, exc)
            continue
        for event in alert.events:
            kind = (
                event.normalized.get("winlog.channel", "?"),
                event.normalized.get("event.code", "?"),
            )
            events_by_type[kind] += 1
            cases_by_type[kind].add(case.source_ref)
            for name, value in event.fields.items():
                if value is None or value.strip() in _EMPTY:
                    continue
                key = (*kind, name)
                present[key] += 1
                lengths[key][len(value)] += 1
                example.setdefault(key, value[:EXAMPLE_CHARS].replace("\n", " "))
        logger.info(
            "%d/%d %s : %d événements", number, len(cases), case.source_ref, len(alert.events)
        )
        del alert

    whitelist = set(WHITELIST)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "channel",
                "event_id",
                "events",
                "cases",
                "field",
                "present",
                "presence",
                "median_len",
                "whitelisted",
                "example",
            ]
        )
        for (channel, code, name), count in sorted(
            present.items(), key=lambda kv: (-events_by_type[kv[0][:2]], kv[0][:2], -kv[1], kv[0])
        ):
            total = events_by_type[(channel, code)]
            writer.writerow(
                [
                    channel,
                    code,
                    total,
                    len(cases_by_type[(channel, code)]),
                    name,
                    count,
                    f"{count / total:.3f}",
                    _median(lengths[(channel, code, name)]),
                    "yes" if name in whitelist else "no",
                    example[(channel, code, name)],
                ]
            )
    logger.info(
        "%d cas, %d types d'événements, %d couples type × champ → %s",
        len(cases),
        len(events_by_type),
        len(present),
        out,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
