"""Préparation d'un cas importé : du fichier brut à l'alerte prête pour le LLM (cadrage § 5.2).

Étapes, toutes déterministes :

1. normalisation ECS de chaque événement, puis, pour un cas bénin (C3), restriction à l'hôte
   et à la fenêtre de 5 minutes validés (``EventScope``) ;
2. ordre chronologique (sans horodatage en dernier, puis ordre des sources et des lignes) et
   attribution des références ``E001``, ``E002``… ;
3. détection Sigma (si un jeu de règles est fourni) ;
4. sélection des événements envoyés au LLM, sous le budget ``token_budget.case_alert``.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from src.core.config import Settings
from src.detection.selector import CaseEvent, Selection, select_events
from src.detection.sigma_engine import CompiledRuleset, Detection, run_rules
from src.ingestion.anonymizer import Pseudonymizer
from src.ingestion.normalizer import event_timestamp, normalize
from src.ingestion.parsers import ParsedSource, TooLargeError


@dataclass(frozen=True)
class PreparedEvent:
    """Un événement ordonné et référencé, avec ses trois représentations."""

    seq: int
    event_ref: str
    source_index: int
    fields: dict[str, str]
    normalized: dict[str, str]
    raw: str
    timestamp: datetime | None


@dataclass(frozen=True)
class CaseDetection:
    """Une règle Sigma déclenchée, rattachée aux références des événements du cas."""

    rule_id: str
    title: str
    level: str
    tags: list[str]
    event_refs: list[str]


@dataclass
class PreparedCase:
    """Un cas prêt à être stocké puis analysé."""

    sources: list[ParsedSource]
    events: list[PreparedEvent]
    detections: list[CaseDetection]
    selection: Selection


@dataclass(frozen=True)
class EventScope:
    """Restriction d'un cas à un hôte et à une fenêtre ``[début, fin[`` (cas bénins C3)."""

    host: str
    start: datetime
    end: datetime

    @classmethod
    def from_raw_labels(cls, labels: dict[str, Any]) -> "EventScope":
        """Portée enregistrée dans ``eval_cases.raw_labels`` par ``benign_cases``."""
        start = datetime.fromisoformat(str(labels["window_start"]))
        return cls(
            host=str(labels["host"]),
            start=start,
            end=start + timedelta(seconds=int(labels["window_seconds"])),
        )

    def contains(self, normalized: dict[str, str], moment: datetime | None) -> bool:
        """Vrai si l'événement vient de l'hôte et tombe dans la fenêtre."""
        return (
            moment is not None
            and normalized.get("host.name") == self.host
            and self.start <= moment < self.end
        )


def select_case_events(
    events: list[PreparedEvent], detections: list[Detection], settings: Settings
) -> Selection:
    """Sélection des événements envoyés au LLM, avec les paramètres de ``settings``.

    Partagée par l'import et par le rechargement d'un cas enregistré : les deux doivent donner
    exactement la même vue.
    """
    # Anonymisation active : le budget est compté sur les lignes pseudonymisées, plus longues
    # que les originales (HOST_3f9a2c1b), avec le même sel que l'analyse (§ 5.12).
    measure = None
    salt = settings.anonymization_salt
    if settings.anonymization.enabled and salt is not None:
        pseudonymizer = Pseudonymizer(salt.get_secret_value().encode("utf-8"))
        pseudonymizer.learn(e.normalized for e in events)
        measure = pseudonymizer.anonymize
    return select_events(
        [CaseEvent(e.event_ref, e.fields, e.normalized) for e in events],
        detections,
        budget_tokens=settings.token_budget.case_alert,
        max_events=settings.selection.max_events,
        context_per_process=settings.selection.context_per_process,
        value_max_chars=settings.selection.value_max_chars,
        min_fields=settings.selection.min_fields,
        fallback_value_chars=settings.selection.fallback_value_chars,
        measure=measure,
    )


def event_ref(seq: int) -> str:
    """Référence courte d'un événement : ``E001`` ; le format s'élargit au-delà de 999."""
    return f"E{seq:03d}"


def prepare_case(
    sources: list[ParsedSource],
    ruleset: CompiledRuleset | None,
    settings: Settings,
    *,
    scope: EventScope | None = None,
) -> PreparedCase:
    """Normalise, ordonne, détecte et sélectionne les événements d'un import.

    Args:
        sources: fichiers (ou alerte collée) déjà lus.
        ruleset: règles Sigma converties, ou ``None`` pour se passer de détection.
        settings: configuration (limites d'import, budget et paramètres de sélection).
        scope: restriction à un hôte et à une fenêtre (cas bénins) ; la limite du nombre
            d'événements s'applique après cette restriction.

    Returns:
        Le cas préparé.

    Raises:
        TooLargeError: le cas dépasse le nombre maximal d'événements.
    """
    limit = settings.ingestion.max_events
    total = sum(len(parsed.records) for parsed in sources)
    if scope is None and total > limit:  # refus avant de normaliser un import géant
        msg = f"Trop d'événements ({total}) : la limite est de {limit}."
        raise TooLargeError(msg)
    items = []
    for source_index, parsed in enumerate(sources):
        for record_index, record in enumerate(parsed.records):
            normalized = normalize(record.fields)
            moment = event_timestamp(normalized)
            if scope is None or scope.contains(normalized, moment):
                items.append((moment, source_index, record_index, record, normalized))
    if len(items) > limit:
        msg = f"Trop d'événements ({len(items)}) : la limite est de {limit}."
        raise TooLargeError(msg)
    items.sort(key=lambda i: (i[0] is None, i[0] or datetime.min, i[1], i[2]))

    events = [
        PreparedEvent(
            seq=seq,
            event_ref=event_ref(seq),
            source_index=source_index,
            fields=record.fields,
            normalized=normalized,
            raw=record.raw,
            timestamp=moment,
        )
        for seq, (moment, source_index, _, record, normalized) in enumerate(items, start=1)
    ]

    detections = run_rules(ruleset, [e.fields for e in events]) if ruleset else []
    selection = select_case_events(events, detections, settings)
    case_detections = [
        CaseDetection(d.rule_id, d.title, d.level, d.tags, [events[r].event_ref for r in d.rows])
        for d in detections
    ]
    return PreparedCase(sources, events, case_detections, selection)
