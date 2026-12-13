"""Attentes de quota routées vers la requête qui attend.

Un seul ``GroqClient`` sert toutes les requêtes de l'API ; son rappel ``on_wait`` est
``notify``. Chaque thread de travail pose son propre écouteur dans ``listener`` (une
``ContextVar``) : l'attente est annoncée à la bonne requête, et seulement à elle.
"""

from collections.abc import Callable
from contextvars import ContextVar

listener: ContextVar[Callable[[str, float], None] | None] = ContextVar(
    "wait_listener", default=None
)


def notify(model: str, seconds: float) -> None:
    """Prévient l'écouteur du contexte courant d'une attente de ``seconds`` sur ``model``."""
    callback = listener.get()
    if callback is not None:
        callback(model, seconds)
