"""Passerelle SSE : relaie vers le client les événements d'un travail synchrone.

L'analyse reste synchrone (httpx, ``time.sleep`` du limiteur). Elle tourne dans un thread de
travail ; chaque ``emit`` y est déposé dans une file asyncio, dans l'ordre, puis écrit sous la
forme d'une trame SSE. Le flux se termine toujours par ``done``, y compris après une ``error``.
"""

import asyncio
import contextlib
import json
import logging
from collections.abc import AsyncIterator, Callable
from typing import Any

logger = logging.getLogger(__name__)

Emit = Callable[[str, dict[str, Any]], None]

ERROR_ACTION = "Réessayer ; si l'erreur persiste, voir les logs du backend."

_END = object()

# Références fortes vers les threads en cours : asyncio ne garde que des références faibles, et
# un travail dont le client s'est déconnecté doit aller au bout.
_RUNNING: set[asyncio.Task[None]] = set()


def format_event(name: str, data: dict[str, Any]) -> str:
    """Une trame SSE : ``event: <nom>``, puis ``data:`` en JSON compact UTF-8."""
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=str)
    return f"event: {name}\ndata: {payload}\n\n"


async def stream_worker(work: Callable[[Emit], dict[str, Any] | None]) -> AsyncIterator[str]:
    """Exécute ``work(emit)`` dans un thread et produit ses événements, puis ``done``.

    Le dictionnaire renvoyé par ``work`` devient les données de ``done`` (vide sinon).

    Une exception non gérée de ``work`` devient un événement ``error``. Si le client se
    déconnecte, le générateur est fermé mais le thread va au bout : un appel déjà payé est
    toujours enregistré.
    """
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[Any] = asyncio.Queue()

    def post(item: object) -> None:
        # Boucle fermée : le client est parti, l'événement est ignoré.
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(queue.put_nowait, item)

    def emit(name: str, data: dict[str, Any]) -> None:
        post((name, data))

    result: dict[str, Any] = {}

    def run() -> None:
        try:
            result.update(work(emit) or {})
        except Exception as exc:  # toute panne devient un événement « error »
            logger.exception("Échec du travail diffusé en SSE")
            emit("error", {"message": f"Erreur inattendue : {exc}", "action": ERROR_ACTION})
        finally:
            post(_END)

    task = asyncio.create_task(asyncio.to_thread(run))
    _RUNNING.add(task)
    task.add_done_callback(_RUNNING.discard)
    while True:
        item = await queue.get()
        if item is _END:
            break
        name, data = item
        yield format_event(name, data)
    yield format_event("done", result)
