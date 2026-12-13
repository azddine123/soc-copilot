"""Fixtures communes des tests de l'API : application sur une base de test migrée.

Chargé comme greffon par ``conftest.py`` : les tests n'importent pas ces fixtures.
"""

import json
from collections.abc import Callable, Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from api import deps
from src.core.config import get_settings
from src.detection.sigma_compiler import compile_rules
from src.ingestion.parsers import ParsedSource, RawRecord
from src.storage.database import get_engine, get_session_factory
from src.storage.models import SourceFormat
from tests.test_migrations import engine_for, fresh_url, migrated_url  # noqa: F401
from tests.test_sigma import WHOAMI

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def whoami_record(computer: str = "WS1") -> dict[str, str]:
    return {
        "EventID": "1",
        "Channel": SYSMON,
        "Computer": computer,
        "Image": "C:\\Windows\\System32\\whoami.exe",
        "CommandLine": "whoami /user",
    }


def whoami_json(computer: str = "WS1") -> bytes:
    return json.dumps(whoami_record(computer)).encode("utf-8")


def source(name: str, *records: dict[str, str]) -> ParsedSource:
    return ParsedSource(
        filename=name,
        file_format=SourceFormat.JSONL,
        records=[RawRecord(fields=r, raw=json.dumps(r)) for r in records],
        size_bytes=1,
        sha256="0" * 64,
    )


def whoami_ruleset():
    return compile_rules([("whoami.yml", WHOAMI)], release="test")


@pytest.fixture
def api_env(
    migrated_url: str,  # noqa: F811 — fixture importée de test_migrations
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[Callable[[], TestClient]]:
    """Fabrique de clients sur la base de test ; règles Sigma réduites à « whoami »."""
    monkeypatch.setenv("DATABASE_URL", migrated_url)
    get_settings.cache_clear()
    get_engine.cache_clear()
    get_session_factory.cache_clear()
    deps.reset_analyzer()
    clients: list[TestClient] = []

    def make() -> TestClient:
        from main import create_app

        app = create_app()
        app.dependency_overrides[deps.get_ruleset] = whoami_ruleset
        clients.append(TestClient(app))
        return clients[-1]

    yield make
    for client in clients:
        client.close()
    deps.reset_analyzer()
    get_engine().dispose()


@pytest.fixture
def db_engine(api_env) -> Engine:
    return get_engine()
