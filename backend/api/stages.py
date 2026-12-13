"""Étapes d'une analyse affichées dans l'interface : libellés et durées."""

import time
from collections.abc import Callable
from typing import Any

LABELS = {
    "queue": "En attente de la fin de l'analyse en cours…",
    "retrieval": "Recherche dans la base (ATT&CK, Sigma, CISA)…",
    "prompt": "Préparation du prompt…",
    "llm": "Analyse par le LLM…",
    "verification": "Vérification des preuves…",
    "graph": "Construction du graphe d'attaque…",
    "storage": "Enregistrement…",
}


class StageTracker:
    """Transforme les rappels ``(étape, "start" | "done")`` en données d'événement ``stage``."""

    def __init__(self, mode: str, clock: Callable[[], float] = time.monotonic) -> None:
        self.mode = mode
        self._clock = clock
        self._started: dict[str, float] = {}

    def event(self, stage: str, status: str) -> dict[str, Any]:
        """Données de l'événement ; la durée est mesurée de ``start`` à ``done``."""
        duration: int | None = None
        if status == "start":
            self._started[stage] = self._clock()
        elif stage in self._started:
            duration = round((self._clock() - self._started.pop(stage)) * 1000)
        return {
            "id": stage,
            "label": LABELS.get(stage, stage),
            "status": "running" if status == "start" else "done",
            "mode": self.mode,
            "duration_ms": duration,
        }
