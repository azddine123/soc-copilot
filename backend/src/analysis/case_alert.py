"""Alerte consolidée d'un cas : ce que ``analyzer.run`` analyse (cadrage § 4.2 et § 5.2)."""

import uuid
from dataclasses import dataclass

from src.llm.prompts import CaseView
from src.pipeline.case_import import PreparedCase, PreparedEvent


def alert_source(detections: int) -> str:
    """Origine de l'alerte, affichée dans la carte d'incident (sans titre de règle)."""
    if detections == 0:
        return "Sélection par EventID (aucune règle Sigma déclenchée)"
    plural = "s" if detections > 1 else ""
    return f"Sigma : {detections} règle{plural} déclenchée{plural}"


@dataclass(frozen=True)
class CaseAlert:
    """Un cas prêt à analyser : vue envoyée au LLM et événements pour la vérification."""

    case_id: uuid.UUID | None
    view: CaseView  # résumé et lignes : identiques dans les deux modes
    events: list[PreparedEvent]  # tous les événements du cas (vérification, graphe)
    selected_refs: list[str]  # événements envoyés au LLM
    alert_source: str

    @classmethod
    def from_prepared(cls, prepared: PreparedCase, case_id: uuid.UUID | None) -> "CaseAlert":
        """Alerte d'un cas préparé par ``prepare_case`` (et éventuellement enregistré)."""
        return cls(
            case_id=case_id,
            view=CaseView.from_selection(prepared.selection),
            events=list(prepared.events),
            selected_refs=list(prepared.selection.selected),
            alert_source=alert_source(len(prepared.detections)),
        )
