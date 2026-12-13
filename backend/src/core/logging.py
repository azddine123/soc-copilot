"""Configuration du logging : un format unique pour l'application et Uvicorn."""

import logging

LOG_FORMAT = "%(asctime)s %(levelname)-8s %(name)s — %(message)s"
HANDLER_NAME = "soc-copilot"
_UVICORN_LOGGERS = ("uvicorn", "uvicorn.error", "uvicorn.access")


def configure_logging(level: str = "INFO") -> None:
    """Ajoute le handler du copilote au logger racine ; peut être rappelée sans le doubler.

    Les handlers posés par d'autres composants (pytest, outils de supervision…) sont
    conservés. Les loggers d'Uvicorn perdent leurs propres handlers et remontent au logger
    racine : toutes les lignes ont alors le même format.

    Args:
        level: niveau minimal (DEBUG, INFO, WARNING ou ERROR), insensible à la casse.
    """
    root = logging.getLogger()
    root.setLevel(level.upper())
    if not any(handler.get_name() == HANDLER_NAME for handler in root.handlers):
        handler = logging.StreamHandler()
        handler.set_name(HANDLER_NAME)
        handler.setFormatter(logging.Formatter(LOG_FORMAT))
        root.addHandler(handler)
    for name in _UVICORN_LOGGERS:
        uvicorn_logger = logging.getLogger(name)
        uvicorn_logger.handlers.clear()
        uvicorn_logger.propagate = True
