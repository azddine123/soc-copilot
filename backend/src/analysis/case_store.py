"""Rechargement d'un cas enregistré en alerte analysable (API, cadrage § 5.2).

Les fichiers bruts ne sont pas conservés : on reconstruit les événements et les détections à
partir de la base, on rejoue la sélection, puis on compare son empreinte à celle de l'import.
Seule cette vérification garantit que le LLM voit exactement ce qui a été montré à l'analyste.
"""

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from src.analysis.case_alert import CaseAlert, alert_source
from src.core.config import Settings
from src.detection.selector import SELECTION_VERSION, selection_fingerprint
from src.detection.sigma_engine import LEVEL_ORDER, Detection
from src.llm.prompts import CaseView
from src.pipeline.case_import import PreparedEvent, select_case_events
from src.storage.models import Alert, CaseOrigin, Conversation, Event

EVALUATION_MESSAGE = "Cas d'évaluation : l'analyser avec le runner (make eval)."
DRIFT_MESSAGE = (
    f"La sélection de ce cas a changé depuis son import ({SELECTION_VERSION}) : "
    "réimporter les fichiers."
)


class CaseNotFoundError(LookupError):
    """Aucun cas ne porte cet identifiant."""


class SelectionDriftError(RuntimeError):
    """La sélection rejouée diffère de celle de l'import : l'analyse serait faussée."""


def load_case_alert(session: Session, case_id: uuid.UUID, settings: Settings) -> CaseAlert:
    """Reconstruit l'alerte d'un cas enregistré, avec la sélection de son import.

    Raises:
        CaseNotFoundError: cas inconnu.
        SelectionDriftError: cas d'évaluation (seuls les événements envoyés sont stockés), ou
            sélection rejouée différente de celle de l'import.
    """
    case = session.get(Conversation, case_id)
    if case is None:
        raise CaseNotFoundError(str(case_id))
    if case.origin == CaseOrigin.EVALUATION:
        raise SelectionDriftError(EVALUATION_MESSAGE)

    rows = session.scalars(
        select(Event).where(Event.conversation_id == case_id).order_by(Event.seq)
    ).all()
    # Les fichiers d'un même import ont la même date de création : leur rang d'origine n'est
    # pas en base. On les numérote dans l'ordre de leur premier événement ; ce rang ne sert
    # qu'au stockage, ni à la sélection ni à l'analyse.
    rank: dict[uuid.UUID, int] = {}
    for row in rows:
        rank.setdefault(row.source_file_id, len(rank))
    events = [
        PreparedEvent(
            seq=row.seq,
            event_ref=row.event_ref,
            source_index=rank.get(row.source_file_id, 0),
            fields=dict(row.fields),
            normalized=dict(row.normalized),
            raw=row.raw,
            timestamp=row.timestamp,
        )
        for row in rows
    ]
    index_of = {e.event_ref: index for index, e in enumerate(events)}
    alerts = session.scalars(select(Alert).where(Alert.conversation_id == case_id)).all()
    detections = [
        Detection(
            a.rule_id,
            a.rule_title,
            str(a.rule_level),
            list(a.attack_tags),
            sorted(index_of[ref] for ref in a.event_refs if ref in index_of),
        )
        for a in alerts
    ]
    detections.sort(key=lambda d: (-LEVEL_ORDER.get(d.level, 0), d.rule_id))

    selection = select_case_events(events, detections, settings)
    if selection_fingerprint(selection) != case.selection_hash:
        raise SelectionDriftError(DRIFT_MESSAGE)
    return CaseAlert(
        case_id=case_id,
        view=CaseView.from_selection(selection),
        events=events,
        selected_refs=list(selection.selected),
        alert_source=alert_source(len(detections)),
    )
