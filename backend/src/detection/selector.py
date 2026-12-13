"""Sélection des événements envoyés au LLM et résumé du cas (cadrage § 5.4).

La sélection est **déterministe** et **identique dans les deux modes** comparés : même import,
mêmes événements, mêmes lignes. Elle procède par priorité décroissante :

1. les événements détectés par Sigma, du niveau de règle le plus élevé au plus faible ;
2. leur contexte : processus parent, processus enfants, connexions réseau et fichiers créés
   par le même processus (``context_per_process`` au plus pour chaque catégorie) ;
3. des EventID à forte valeur pour compléter le budget : les plus proches dans le temps des
   détections d'abord (ou, sans détection, dans un ordre fixe de valeur) ;
4. diversité (sélection v2) : un représentant par (canal, EventID) pas encore représenté, des
   types les plus fréquents aux plus rares ; le représentant est l'événement le plus proche
   d'une détection (sans détection, le premier). Une détection isolée, par exemple un
   artefact du lab, ne cache plus les autres types d'événements du cas ;
5. sans détection ni EventID à forte valeur, les événements du cas dans l'ordre chronologique
   (sinon le LLM ne verrait que le résumé) ;

puis replie les doublons (même hôte, même EventID, même exécutable, même ligne de commande,
même cible), comptés sur tout le cas, et ajoute les événements tant que le résumé et les
lignes tiennent dans le budget de tokens. Le rendu final est chronologique.

Ni le résumé ni les lignes ne contiennent de titre ou de tag de règle Sigma.
"""

import hashlib
import json
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from src.core.tokens import count_tokens
from src.detection.sigma_engine import LEVEL_ORDER, Detection
from src.ingestion.compact import compact_event, compact_line
from src.ingestion.normalizer import event_timestamp

# Version des règles de sélection et de la vue compacte, figée dans chaque campagne
# d'évaluation (runner.PROTOCOL_KEYS). Ne plus y toucher après le début de la campagne
# officielle ; toute modification change de version (cadrage § 5.4 et § 6.8, D59).
SELECTION_VERSION = "selection-v2"

_SYSMON = "Microsoft-Windows-Sysmon/Operational"
# Ordre de repli quand aucune règle ne s'est déclenchée : de l'indice le plus fort au plus faible.
HIGH_VALUE_EVENTS = (
    ("Security", "4662"),  # accès à un objet de l'annuaire (DCSync)
    ("Security", "4698"),  # tâche planifiée créée
    ("Security", "4720"),  # compte créé
    ("System", "7045"),  # service installé
    (_SYSMON, "8"),  # thread distant créé
    (_SYSMON, "10"),  # accès à un processus (LSASS…)
    ("Security", "4688"),  # processus créé
    (_SYSMON, "1"),
    (_SYSMON, "13"),  # registre modifié
    (_SYSMON, "22"),  # requête DNS
    (_SYSMON, "3"),  # connexion réseau
    (_SYSMON, "11"),  # fichier créé
    ("Microsoft-Windows-PowerShell/Operational", "4104"),  # bloc de script
    ("Security", "4624"),  # ouverture de session
    ("Security", "4672"),  # privilèges spéciaux
)
_HIGH_VALUE_RANK = {key: rank for rank, key in enumerate(HIGH_VALUE_EVENTS)}
_ACTIVITY_CODES = {"3", "11", "22"}  # connexions, fichiers et DNS d'un processus


@dataclass(frozen=True)
class CaseEvent:
    """Un événement du cas, déjà ordonné et référencé."""

    event_ref: str
    fields: dict[str, str]
    normalized: dict[str, str]


@dataclass
class Selection:
    """Résultat de la sélection : ce que le LLM verra, et ce que cela coûte en tokens."""

    selected: list[str]
    duplicates: dict[str, int] = field(default_factory=dict)
    summary: dict[str, Any] = field(default_factory=dict)
    lines: list[str] = field(default_factory=list)
    tokens: int = 0


# Longueur des listes du résumé (sélection v2 : 10, 10 et 15 auparavant, 522 tokens sur le DCSync).
SUMMARY_HOSTS, SUMMARY_ACCOUNTS, SUMMARY_EVENT_TYPES = 5, 5, 8


def _top(counter: Counter[str], limit: int, key: str) -> list[dict[str, Any]]:
    return [{key: name, "events": count} for name, count in counter.most_common(limit)]


def case_summary(events: list[CaseEvent], detections: list[Detection]) -> dict[str, Any]:
    """Résumé déterministe du cas : période, hôtes, comptes, types d'événements, détections.

    Les détections ne sont décrites que par leur nombre et leurs niveaux, jamais par leur titre
    ou leurs tags : ils trahiraient la réponse.
    """
    timestamps = sorted(e.normalized["@timestamp"] for e in events if "@timestamp" in e.normalized)
    hosts = Counter(e.normalized["host.name"] for e in events if "host.name" in e.normalized)
    accounts = Counter(
        "\\".join(filter(None, (e.normalized.get("user.domain"), e.normalized["user.name"])))
        for e in events
        if "user.name" in e.normalized
    )
    types = Counter(
        f"{e.normalized.get('winlog.channel', '?')} / {e.normalized.get('event.code', '?')}"
        for e in events
    )
    by_level = Counter(d.level for d in detections)
    return {
        "events": len(events),
        "period": {"start": timestamps[0], "end": timestamps[-1]} if timestamps else None,
        "hosts": _top(hosts, SUMMARY_HOSTS, "name"),
        "accounts": _top(accounts, SUMMARY_ACCOUNTS, "name"),
        "event_types": _top(types, SUMMARY_EVENT_TYPES, "type"),
        "detections": {
            "total": len(detections),
            "by_level": dict(sorted(by_level.items(), key=lambda kv: -LEVEL_ORDER.get(kv[0], 0))),
        },
    }


def _dedup_key(event: CaseEvent) -> tuple[str, ...]:
    n = event.normalized
    target = (
        n.get("file.path")
        or n.get("target.process.executable")
        or n.get("destination.ip")
        or n.get("registry.path")
        or n.get("dns.question.name")
        or n.get("user.target.name")
        or ""
    )
    return (
        n.get("host.name", ""),
        n.get("event.code", ""),
        n.get("process.executable", ""),
        n.get("process.command_line", ""),
        target,
    )


def _event_type(event: CaseEvent) -> tuple[str, str]:
    return (event.normalized.get("winlog.channel", ""), event.normalized.get("event.code", ""))


def _diversity(
    events: list[CaseEvent],
    represented: set[tuple[str, str]],
    distance: Callable[[int], float],
) -> list[int]:
    """Un représentant par (canal, EventID) pas encore représenté (sélection v2).

    Les types sont pris par fréquence décroissante, puis par nom ; le représentant d'un type
    est son événement le plus proche d'une détection (sans détection, le premier).
    """
    by_type: defaultdict[tuple[str, str], list[int]] = defaultdict(list)
    for index, event in enumerate(events):
        by_type[_event_type(event)].append(index)
    ordered = sorted(by_type, key=lambda kind: (-len(by_type[kind]), kind))
    return [
        min(by_type[kind], key=lambda index: (distance(index), index))
        for kind in ordered
        if kind not in represented
    ]


def _priority_order(
    events: list[CaseEvent], detections: list[Detection], context_per_process: int
) -> list[int]:
    """Indices des événements candidats, du plus important au moins important."""
    level_of: dict[int, int] = {}
    for detection in detections:
        for row in detection.rows:
            level_of[row] = max(level_of.get(row, -1), LEVEL_ORDER.get(detection.level, 0))
    high_value = [
        (_HIGH_VALUE_RANK[key], index)
        for index, event in enumerate(events)
        if (key := _event_type(event)) in _HIGH_VALUE_RANK
    ]

    detected = sorted(level_of, key=lambda row: (-level_of[row], row))
    creation: dict[str, int] = {}
    children: defaultdict[str, list[int]] = defaultdict(list)
    activity: defaultdict[str, list[int]] = defaultdict(list)
    for index, event in enumerate(events):
        n = event.normalized
        code, guid = n.get("event.code"), n.get("process.entity_id")
        if code in {"1", "4688"} and guid:
            creation.setdefault(guid, index)
            if n.get("process.parent.entity_id"):
                children[n["process.parent.entity_id"]].append(index)
        elif code in _ACTIVITY_CODES and guid:
            activity[guid].append(index)

    context: list[int] = []
    for row in detected:
        n = events[row].normalized
        guid, parent = n.get("process.entity_id"), n.get("process.parent.entity_id")
        if parent and parent in creation:
            context.append(creation[parent])
        if guid:
            context.extend(children[guid][:context_per_process])
            context.extend(activity[guid][:context_per_process])

    # Distance aux détections : complément et diversité prennent d'abord le plus proche.
    anchors = [m for row in detected if (m := event_timestamp(events[row].normalized))]

    def distance(index: int) -> float:
        if not anchors:
            return 0.0  # sans détection : l'ordre des indices (chronologique) départage
        moment = event_timestamp(events[index].normalized)
        if moment is None:
            return float("inf")
        return min(abs((moment - anchor).total_seconds()) for anchor in anchors)

    if detected:
        fill = [i for _, i in sorted(high_value, key=lambda r: (distance(r[1]), r[0], r[1]))]
    else:  # sans détection : ordre fixe de valeur
        fill = [index for _, index in sorted(high_value)]

    order: list[int] = []
    seen: set[int] = set()

    def extend(indices: list[int]) -> None:
        for index in indices:
            if index not in seen:
                seen.add(index)
                order.append(index)

    extend([*detected, *context, *fill])
    extend(_diversity(events, {_event_type(events[i]) for i in order}, distance))
    if not detected and not high_value:  # ni détection ni forte valeur : ordre chronologique
        extend(list(range(len(events))))
    return order


def select_events(
    events: list[CaseEvent],
    detections: list[Detection],
    *,
    budget_tokens: int,
    max_events: int,
    context_per_process: int,
    value_max_chars: int,
    min_fields: int = 0,
    fallback_value_chars: int = 120,
    measure: Callable[[str], str] | None = None,
) -> Selection:
    """Choisit les événements envoyés au LLM, sous un budget de tokens.

    Args:
        events: événements du cas, dans l'ordre chronologique de leurs ``event_ref``.
        detections: règles Sigma déclenchées (indices dans ``events``).
        budget_tokens: tokens disponibles pour le résumé et les lignes.
        max_events: nombre maximal de lignes.
        context_per_process: contexte ajouté par processus et par catégorie.
        value_max_chars: taille maximale d'une valeur avant troncature.
        min_fields: seuil du repli de la vue compacte (``compact_event``).
        fallback_value_chars: taille maximale d'une valeur ajoutée par ce repli.
        measure: transformation appliquée avant de compter les tokens (pseudonymisation,
            quand l'anonymisation est active) : le budget porte sur ce qui est envoyé.

    Returns:
        La sélection : références retenues (ordre chronologique), doublons repliés,
        résumé, lignes JSON et tokens consommés.
    """
    sent = measure or (lambda text: text)
    summary = case_summary(events, detections)
    tokens = count_tokens(sent(json.dumps(summary, ensure_ascii=False)))

    # Doublons comptés sur tout le cas : le représentant d'un type (diversité) porte le nombre
    # d'événements de même clé, même s'ils ne sont pas candidats (4771 × 40 → repeated 39).
    same_key = Counter(_dedup_key(event) for event in events)
    representatives: list[int] = []
    folded: Counter[int] = Counter()
    seen_keys: set[tuple[str, ...]] = set()
    for index in _priority_order(events, detections, context_per_process):
        key = _dedup_key(events[index])
        if key not in seen_keys:
            seen_keys.add(key)
            representatives.append(index)
            folded[index] = same_key[key] - 1

    detected_rows = {row for detection in detections for row in detection.rows}
    kept: dict[int, str] = {}
    for index in representatives:
        if len(kept) >= max_events:
            break
        event = events[index]
        view = compact_event(
            event.event_ref,
            event.fields,
            event.normalized,
            value_max_chars=value_max_chars,
            duplicates=folded[index],
            min_fields=min_fields,
            fallback_value_chars=fallback_value_chars,
        )
        if index not in detected_rows and _is_empty(view):
            continue  # rien hors du contexte (handoff 4b § 5.3) : aucune information
        line = compact_line(view)
        cost = count_tokens(sent(line)) + 1  # +1 pour le retour à la ligne
        if tokens + cost <= budget_tokens:
            kept[index] = line
            tokens += cost

    ordered = sorted(kept)
    return Selection(
        selected=[events[i].event_ref for i in ordered],
        duplicates={events[i].event_ref: folded[i] for i in ordered if folded[i]},
        summary=summary,
        lines=[kept[i] for i in ordered],
        tokens=tokens,
    )


_CONTEXT_KEYS = frozenset({"ref", "time", "host", "channel", "event_id", "repeated"})


def _is_empty(view: dict[str, str]) -> bool:
    """Vue compacte sans aucun champ hors du contexte (horodatage, hôte, canal, EventID)."""
    return set(view) <= _CONTEXT_KEYS


def selection_fingerprint(selection: Selection) -> str:
    """Empreinte SHA-256 du résumé et des lignes : ce que le LLM voit d'un cas."""
    payload = json.dumps(
        {"summary": selection.summary, "lines": selection.lines},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
