"""Santé du socle : route /api/health et vérifications de PostgreSQL et ChromaDB."""

import os
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url

from src.core import health
from src.core.health import CheckResult


def _ok(*_args: object, **_kwargs: object) -> CheckResult:
    return CheckResult(status="ok", latency_ms=1)


def _client() -> TestClient:
    # Import tardif : l'application lit la configuration préparée par le conftest.
    from main import create_app

    return TestClient(create_app())


@pytest.fixture
def heartbeat_server() -> Iterator[Callable[[int], int]]:
    """Démarre un petit serveur HTTP local qui répond à /api/v2/heartbeat avec un code donné."""
    servers: list[ThreadingHTTPServer] = []

    def start(status_code: int) -> int:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = b'{"nanosecond heartbeat": 1}'
                code = status_code if self.path == "/api/v2/heartbeat" else 404
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: object) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server.server_address[1]

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def test_health_ok_when_dependencies_up(monkeypatch):
    monkeypatch.setattr(health, "check_database", _ok)
    monkeypatch.setattr(health, "check_chroma", _ok)
    with _client() as client:
        response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_live_route_needs_no_database(monkeypatch):
    def _fail(*_args: object, **_kwargs: object) -> CheckResult:
        raise AssertionError("/api/live ne doit pas toucher la base")

    monkeypatch.setattr(health, "check_database", _fail)
    monkeypatch.setattr(health, "check_chroma", _fail)
    with _client() as client:
        response = client.get("/api/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_health_degraded_when_database_down(monkeypatch):
    # Vrai check_database sur la base factice du conftest (port 9 : connexion refusée).
    monkeypatch.setattr(health, "check_chroma", _ok)
    with _client() as client:
        response = client.get("/api/health")
    body = response.json()
    assert response.status_code == 200  # le processus répond ; l'état est dans « status »
    assert body["status"] == "degraded"
    assert body["checks"]["database"]["status"] == "error"
    assert body["checks"]["database"]["detail"]


def test_health_reports_configured_models_and_budget(monkeypatch):
    monkeypatch.setenv("LLM__ANALYSIS_MODEL", "test/analysis-model")
    monkeypatch.setenv("JUDGE__MODEL", "test/judge-model")
    monkeypatch.setattr(health, "check_database", _ok)
    monkeypatch.setattr(health, "check_chroma", _ok)
    with _client() as client:
        body = client.get("/api/health").json()
    assert body["models"]["analysis"] == "test/analysis-model"
    assert body["models"]["judge"] == "test/judge-model"
    assert body["request_budget"] == {"tokens": 7850, "tpm_limit": None}  # modèle sans limite


def test_health_reports_missing_api_keys(monkeypatch):
    monkeypatch.setattr(health, "check_database", _ok)
    monkeypatch.setattr(health, "check_chroma", _ok)
    with _client() as client:
        assert client.get("/api/health").json()["api_keys"] == {"groq": False, "gemini": False}


def test_empty_api_key_counts_as_missing(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "")  # « GROQ_API_KEY= » tel que dans .env.example
    monkeypatch.setenv("GEMINI_API_KEY", "gem-key")
    monkeypatch.setattr(health, "check_database", _ok)
    monkeypatch.setattr(health, "check_chroma", _ok)
    with _client() as client:
        assert client.get("/api/health").json()["api_keys"] == {"groq": False, "gemini": True}


def test_health_never_exposes_secrets(monkeypatch):
    monkeypatch.setenv(
        "DATABASE_URL", "postgresql+psycopg://user:db-secret-xyz@127.0.0.1:9/unit_tests"
    )
    monkeypatch.setenv("GROQ_API_KEY", "gsk-test-secret")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-test-secret")
    with _client() as client:
        text = client.get("/api/health").text
    for secret in ("db-secret-xyz", "gsk-test-secret", "gem-test-secret"):
        assert secret not in text


def test_chroma_check_ok_on_heartbeat(heartbeat_server):
    port = heartbeat_server(200)
    assert health.check_chroma("127.0.0.1", port).status == "ok"


def test_chroma_check_error_on_http_failure(heartbeat_server):
    port = heartbeat_server(500)
    result = health.check_chroma("127.0.0.1", port)
    assert result.status == "error"
    assert "500" in result.detail


def test_chroma_check_error_when_unreachable():
    result = health.check_chroma("127.0.0.1", 9, timeout_s=0.5)
    assert result.status == "error"
    assert result.detail


@pytest.mark.integration
def test_database_check_ok_on_real_postgres():
    raw = os.environ.get("TEST_DATABASE_URL")
    if not raw:
        pytest.skip("TEST_DATABASE_URL non défini (voir .env.example)")
    engine = create_engine(make_url(raw).set(database="postgres"))
    try:
        assert health.check_database(engine).status == "ok"
    finally:
        engine.dispose()
