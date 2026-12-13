"""Fixtures communes : chaque test part d'un environnement isolé et de caches vides."""

import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from src.core.config import get_settings
from src.storage.database import get_engine, get_session_factory

pytest_plugins = ["tests.api_fixtures"]

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PROJECT_SETTINGS = PROJECT_ROOT / "config" / "settings.yaml"

# URL factice : le port 9 (discard) refuse les connexions, aucun test unitaire ne touche une base.
UNIT_TEST_DATABASE_URL = "postgresql+psycopg://user:password@127.0.0.1:9/unit_tests"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Isole les tests des variables du shell (.env exporté par le Makefile, surcharges…)."""
    monkeypatch.setenv("SOC_SETTINGS_FILE", str(PROJECT_SETTINGS))
    monkeypatch.setenv("DATABASE_URL", UNIT_TEST_DATABASE_URL)
    for name in ("GROQ_API_KEY", "GEMINI_API_KEY", "ANONYMIZATION_SALT"):
        monkeypatch.delenv(name, raising=False)
    for name in list(os.environ):
        if "__" in name:  # surcharges imbriquées (ex. CHROMA__HOST) venues du shell
            monkeypatch.delenv(name)
    _clear_caches()
    yield
    _clear_caches()


def _clear_caches() -> None:
    get_settings.cache_clear()
    get_engine.cache_clear()
    get_session_factory.cache_clear()
