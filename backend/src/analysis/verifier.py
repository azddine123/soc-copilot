r"""Vérification des preuves citées par le LLM, contre les événements du cas (cadrage § 5.10).

Statuts d'une valeur citée :

- ``verified`` : ``event_ref`` existant, champ présent, valeur identique ;
- ``verified_normalized`` : égalité aux différences près de casse, de barres obliques
  (``\`` et ``/``), d'espaces et d'échappements JSON (``\\`` et ``\"``) ;
- ``partial`` : la valeur citée, d'au moins 8 caractères, est contenue dans la valeur réelle
  (par exemple une ligne de commande tronquée) ;
- ``unverified`` : ``event_ref`` inconnu, champ absent ou valeur introuvable.

Deux niveaux pour chaque élément (correction de l'utilisateur du 26/11/2026) :

- **principal** (``status``) : contre les seuls événements envoyés au LLM, ce que le modèle
  pouvait réellement voir ;
- **secondaire** (``status_case``) : contre tout le cas.

Rien ici ne lève d'exception sur une sortie fantaisiste (``E999``, ``process.foo``) : c'est
simplement ``unverified``.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel

from src.ingestion.compact import REDUCERS, TRUNCATION_MARK
from src.ingestion.normalizer import parse_timestamp
from src.llm.schemas import LLMOutput
from src.pipeline.case_import import PreparedEvent

PARTIAL_MIN_CHARS = 8
TIMELINE_TOLERANCE_SECONDS = 1.0
_SPACES = re.compile(r"\s+")
_ACCOUNT_FIELDS = ("SubjectUserName", "TargetUserName", "User")
_COMMAND_LINE_FIELDS = ("CommandLine", "process.command_line")
# Clés de contexte de la vue compacte (ce que le LLM voit) → champs normalisés.
COMPACT_ALIASES = {
    "time": "@timestamp",
    "host": "host.name",
    "channel": "winlog.channel",
    "event_id": "event.code",
}
_TIME_FIELDS = {"time", "@timestamp"}


class EvidenceStatus(StrEnum):
    """Résultat de la vérification d'une valeur citée."""

    VERIFIED = "verified"
    VERIFIED_NORMALIZED = "verified_normalized"
    PARTIAL = "partial"
    UNVERIFIED = "unverified"


_RANK = {
    EvidenceStatus.UNVERIFIED: 0,
    EvidenceStatus.PARTIAL: 1,
    EvidenceStatus.VERIFIED_NORMALIZED: 2,
    EvidenceStatus.VERIFIED: 3,
}
# Une preuve « appuyée » existe bien dans l'événement, éventuellement tronquée.
SUPPORTED = frozenset(
    {EvidenceStatus.VERIFIED, EvidenceStatus.VERIFIED_NORMALIZED, EvidenceStatus.PARTIAL}
)


_REDUCERS_BY_NAME = {name.lower(): reducer for name, reducer in REDUCERS.items()}


def normalize_value(value: str) -> str:
    r"""Forme comparable : échappements retirés, ``\`` → ``/``, minuscules, espaces réduits."""
    text = value.replace("\\\\", "\\").replace('\\"', '"').replace("\\", "/")
    return _SPACES.sub(" ", text).strip().lower()


@dataclass(frozen=True)
class _IndexedEvent:
    fields: dict[str, str]
    normalized: dict[str, str]
    timestamp: datetime | None
    hosts: frozenset[str]
    accounts: frozenset[str]
    haystack: tuple[str, ...]  # valeurs normalisées de tous les champs (recherche d'IoC)


def _host_names(normalized: dict[str, str]) -> set[str]:
    host = normalized.get("host.name", "").strip().lower()
    return {host, host.split(".", 1)[0]} - {""}


def _account_names(fields: dict[str, str], normalized: dict[str, str]) -> set[str]:
    names: set[str] = set()
    domain = normalized.get("user.domain", "").strip().lower()
    for raw in (
        normalized.get("user.name", ""),
        normalized.get("user.target.name", ""),
        *(fields.get(name, "") for name in _ACCOUNT_FIELDS),
    ):
        value = raw.strip().lower()
        if not value or value == "-":
            continue
        names.add(value)
        short = value.rsplit("\\", 1)[-1]
        names.add(short)
        if domain:
            names.add(f"{domain}\\{short}")
    return names


@dataclass
class CaseIndex:
    """Événements du cas indexés par ``event_ref``, pour vérifier ce que cite le LLM."""

    events: dict[str, _IndexedEvent] = field(default_factory=dict)

    @classmethod
    def from_events(cls, events: list[PreparedEvent]) -> "CaseIndex":
        """Index des champs d'origine, normalisés (ECS), horodatages, hôtes et comptes."""
        index = cls()
        for event in events:
            values = (*event.fields.values(), *event.normalized.values())
            index.events[event.event_ref] = _IndexedEvent(
                fields=event.fields,
                normalized=event.normalized,
                timestamp=event.timestamp,
                hosts=frozenset(_host_names(event.normalized)),
                accounts=frozenset(_account_names(event.fields, event.normalized)),
                haystack=tuple(normalize_value(v) for v in values if v),
            )
        return index

    def refs(self) -> set[str]:
        """Toutes les références du cas."""
        return set(self.events)


def _lookup(event: _IndexedEvent, name: str) -> str | None:
    """Valeur d'un champ : d'abord les champs d'origine, puis les champs normalisés."""
    for source in (event.fields, event.normalized):
        if name in source:
            return source[name]
    lowered = name.strip().lower()
    for source in (event.fields, event.normalized):
        for key, value in source.items():
            if key.lower() == lowered:
                return value
    return None


def compare(cited: str, actual: str) -> EvidenceStatus:
    """Compare une valeur citée à la valeur réelle d'un champ."""
    if cited == actual:
        return EvidenceStatus.VERIFIED
    cited = cited.removesuffix(TRUNCATION_MARK)
    wanted, real = normalize_value(cited), normalize_value(actual)
    if not wanted:
        return EvidenceStatus.UNVERIFIED
    if wanted == real:
        return EvidenceStatus.VERIFIED_NORMALIZED
    if len(cited.strip()) >= PARTIAL_MIN_CHARS and wanted in real:
        return EvidenceStatus.PARTIAL
    return EvidenceStatus.UNVERIFIED


def check_value(
    index: CaseIndex,
    event_ref: str,
    field_name: str,
    value: str,
    *,
    allowed: set[str] | None = None,
) -> EvidenceStatus:
    """Statut d'une valeur citée pour ``event_ref`` et ``field_name``.

    Args:
        index: index du cas.
        event_ref: référence citée (``E017``).
        field_name: champ cité, nom Windows (``CommandLine``) ou ECS (``process.command_line``).
        value: valeur citée.
        allowed: références admises (événements envoyés au LLM) ; ``None`` : tout le cas.
    """
    if allowed is not None and event_ref not in allowed:
        return EvidenceStatus.UNVERIFIED
    event = index.events.get(event_ref)
    if event is None:
        return EvidenceStatus.UNVERIFIED
    name = field_name.strip()
    if name.lower() in _TIME_FIELDS:  # horodatage : même tolérance que la timeline
        return _time_status(event.timestamp, value)
    actual = _lookup(event, COMPACT_ALIASES.get(name.lower(), name))
    if actual is None:
        return EvidenceStatus.UNVERIFIED
    status = compare(value, actual)
    # CallTrace et Hashes sont réduits dans la vue compacte : la forme réduite citée par le
    # modèle est une égalité normalisée avec la valeur d'origine réduite de la même façon.
    reducer = _REDUCERS_BY_NAME.get(name.lower())
    if reducer is None or status in {EvidenceStatus.VERIFIED, EvidenceStatus.VERIFIED_NORMALIZED}:
        return status
    reduced = compare(value, reducer(actual))
    if reduced == EvidenceStatus.VERIFIED:  # égale à la forme réduite, pas à l'origine
        reduced = EvidenceStatus.VERIFIED_NORMALIZED
    return _best([status, reduced])


def _time_status(actual: datetime | None, cited: str) -> EvidenceStatus:
    moment = parse_timestamp(cited)
    if actual is None or moment is None:
        return EvidenceStatus.UNVERIFIED
    gap = abs((moment - actual).total_seconds())
    return (
        EvidenceStatus.VERIFIED if gap <= TIMELINE_TOLERANCE_SECONDS else EvidenceStatus.UNVERIFIED
    )


# --- Résultat --------------------------------------------------------------------------------


class ItemCheck(BaseModel):
    """Un élément vérifié, à deux niveaux (événements envoyés au LLM, puis tout le cas)."""

    kind: str  # catégorie fine : ipv4, fqdn, host, account, command_line, evidence…
    value: str
    event_ref: str | None = None
    field: str | None = None
    technique_id: str | None = None
    status: EvidenceStatus
    status_case: EvidenceStatus


class Verification(BaseModel):
    """Résultat complet, stocké avec le rapport et compté dans l'évaluation."""

    evidence: list[ItemCheck]
    iocs: list[ItemCheck]
    timeline: list[ItemCheck]
    command_lines: list[ItemCheck]
    scope: list[ItemCheck]
    # rates[catégorie] = {"selected": {...}, "case": {...}} : effectifs et taux.
    rates: dict[str, dict[str, dict[str, float]]]
    # Technique → références de ses preuves appuyées (niveau principal), pour le graphe.
    verified_refs_by_technique: dict[str, list[str]]


def _rates(items: list[ItemCheck], attribute: str) -> dict[str, float]:
    counts: dict[str, float] = {status.value: 0 for status in EvidenceStatus}
    for item in items:
        counts[getattr(item, attribute).value] += 1
    total = len(items)
    counts["total"] = total
    verified = counts["verified"] + counts["verified_normalized"]
    counts["verified_rate"] = verified / total if total else 0.0
    counts["supported_rate"] = (verified + counts["partial"]) / total if total else 0.0
    return counts


def _best(statuses: list[EvidenceStatus]) -> EvidenceStatus:
    return max(statuses, key=_RANK.__getitem__, default=EvidenceStatus.UNVERIFIED)


def _ioc_status(index: CaseIndex, value: str, refs: set[str]) -> EvidenceStatus:
    wanted = normalize_value(value)
    if not wanted:
        return EvidenceStatus.UNVERIFIED
    pattern = re.compile(rf"(?<![a-z0-9.]){re.escape(wanted)}(?![a-z0-9])")
    for ref in sorted(refs & index.refs()):
        if any(pattern.search(text) for text in index.events[ref].haystack):
            return EvidenceStatus.VERIFIED
    return EvidenceStatus.UNVERIFIED


def _timeline_status(
    index: CaseIndex, event_ref: str, timestamp: str, refs: set[str]
) -> EvidenceStatus:
    event = index.events.get(event_ref) if event_ref in refs else None
    return EvidenceStatus.UNVERIFIED if event is None else _time_status(event.timestamp, timestamp)


def _scope_status(index: CaseIndex, kind: str, value: str, refs: set[str]) -> EvidenceStatus:
    wanted = value.strip().lower()
    for ref in sorted(refs & index.refs()):
        event = index.events[ref]
        names = event.hosts if kind == "host" else event.accounts
        if wanted and wanted in names:
            return EvidenceStatus.VERIFIED
    return EvidenceStatus.UNVERIFIED


def verify(output: LLMOutput, index: CaseIndex, *, selected_refs: set[str]) -> Verification:
    """Vérifie toute la sortie du LLM, aux deux niveaux.

    Args:
        output: sortie validée (et écrêtée) du modèle, pseudonymes déjà retraduits.
        index: index de tous les événements du cas.
        selected_refs: références des événements envoyés au LLM.
    """
    everything = index.refs()
    levels = {"selected": selected_refs, "case": everything}

    def both(check: Callable[[set[str]], EvidenceStatus]) -> tuple[EvidenceStatus, EvidenceStatus]:
        return check(levels["selected"]), check(levels["case"])

    evidence: list[ItemCheck] = []
    for technique in output.ttp_mapping:
        for item in technique.evidence:
            status, status_case = both(
                lambda refs, item=item: check_value(
                    index, item.event_ref, item.field, item.value, allowed=refs
                )
            )
            evidence.append(
                ItemCheck(
                    kind="evidence",
                    value=item.value,
                    event_ref=item.event_ref,
                    field=item.field,
                    technique_id=technique.technique_id,
                    status=status,
                    status_case=status_case,
                )
            )

    iocs: list[ItemCheck] = []
    for kind, values in output.iocs.model_dump().items():
        for value in values:
            status, status_case = both(lambda refs, value=value: _ioc_status(index, value, refs))
            iocs.append(ItemCheck(kind=kind, value=value, status=status, status_case=status_case))

    timeline: list[ItemCheck] = []
    for entry in output.timeline:
        status, status_case = both(
            lambda refs, entry=entry: _timeline_status(
                index, entry.event_ref, entry.timestamp, refs
            )
        )
        timeline.append(
            ItemCheck(
                kind="timeline",
                value=entry.timestamp,
                event_ref=entry.event_ref,
                status=status,
                status_case=status_case,
            )
        )

    command_lines: list[ItemCheck] = []
    for line in output.observables.command_lines:
        status, status_case = both(
            lambda refs, line=line: _best(
                [
                    check_value(index, line.event_ref, name, line.value, allowed=refs)
                    for name in _COMMAND_LINE_FIELDS
                ]
            )
        )
        command_lines.append(
            ItemCheck(
                kind="command_line",
                value=line.value,
                event_ref=line.event_ref,
                status=status,
                status_case=status_case,
            )
        )

    scope: list[ItemCheck] = []
    for kind, values in (
        ("host", output.scope.affected_hosts),
        ("account", output.scope.affected_accounts),
    ):
        for value in values:
            status, status_case = both(
                lambda refs, kind=kind, value=value: _scope_status(index, kind, value, refs)
            )
            scope.append(ItemCheck(kind=kind, value=value, status=status, status_case=status_case))

    categories = {
        "evidence": evidence,
        "iocs": iocs,
        "timeline": timeline,
        "command_lines": command_lines,
        "scope": scope,
    }
    rates = {
        name: {"selected": _rates(items, "status"), "case": _rates(items, "status_case")}
        for name, items in categories.items()
    }
    by_technique: dict[str, list[str]] = {}
    for item in evidence:
        if item.status in SUPPORTED and item.technique_id and item.event_ref:
            refs = by_technique.setdefault(item.technique_id, [])
            if item.event_ref not in refs:
                refs.append(item.event_ref)
    return Verification(**categories, rates=rates, verified_refs_by_technique=by_technique)
