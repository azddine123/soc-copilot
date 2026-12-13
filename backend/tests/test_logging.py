"""Configuration du logging."""

import logging

from src.core.logging import configure_logging


def test_configure_logging_adds_one_handler_and_keeps_the_others():
    other = logging.NullHandler()  # handler posé par un autre composant (pytest, Uvicorn…)
    root = logging.getLogger()
    root.addHandler(other)
    try:
        configure_logging("warning")
        configure_logging("warning")  # un second appel ne doit pas doubler notre handler
        ours = [handler for handler in root.handlers if handler.get_name() == "soc-copilot"]
        assert len(ours) == 1
        assert other in root.handlers
        assert root.level == logging.WARNING
    finally:
        root.removeHandler(other)


def test_uvicorn_logs_use_the_root_format():
    configure_logging("INFO")
    uvicorn_logger = logging.getLogger("uvicorn.error")
    assert uvicorn_logger.handlers == []
    assert uvicorn_logger.propagate is True
